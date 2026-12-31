// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The one QMDB forest a node keeps, shared by everything that computes,
//! checks, or proves a state root.
//!
//! The payload builder, the engine validator, and the mobile endpoint must all
//! see the same trees: a root the builder computed from one forest and a
//! validator checked against another would disagree even when both are
//! correct. So there is exactly one, behind a lock, cloned by handle.
//!
//! It starts uninitialised. The trees can only be restored once the node's
//! database is open and the canonical head is known, which happens after the
//! components that hold this handle are built. Until [`QmdbNodeState::initialize`]
//! runs, every operation fails — loudly, as an error the engine reports — rather
//! than computing a root from an empty forest and calling a real block invalid.
//!
//! # Persistence
//!
//! The canonical head's tree is written to disk when the head moves, and read
//! back at startup. A QMDB tree cannot be reconstructed from the execution
//! layer's state, because the root depends on the append history and reth's
//! tables do not keep it; so a snapshot that is missing or behind the database's
//! head is a node that cannot compute the next root, and it says so instead of
//! starting. The exception is a database at genesis, which is seeded from the
//! alloc exactly as gov5 does.
//!
//! A database at genesis is also the normal state after a crash before the
//! first persistence: the forest settles canonical blocks before the database
//! commits them, so a node killed early restarts with the database at block 0
//! and the forest's files tens of blocks ahead. Seeding therefore writes the
//! genesis checkpoint at once (in heap mode `forest.bin`; in entry-file mode
//! `forest.ckpt` when the entries move into the file), so the delta log starts
//! at genesis and the restart stops its replay there: the genesis root, checked
//! against the header and the recorded root, with the blocks past it arriving
//! again through the engine. A checkpoint a fold rewrote past the database's
//! head (in either storage mode) is restored from the archived pair under
//! `recovery-archive/fold-<number>-<hash>-*`: the checkpoint the fold replaced
//! and the segment it folded. An archive retires at a later fold once the
//! database's durable head has passed its fold head by
//! [`ARCHIVE_RETIRE_MARGIN`] blocks: the durable head is read from MDBX's
//! `Finish` checkpoint, which an unwind moves back and which, under
//! `--db.sync-mode safe-no-sync`, a power cut can move back too (the default
//! sync mode is durable); an unwind deeper than the margin past a retired
//! archive's head leaves a restart that is refused. The
//! `recovery-archive/rollback-<number>-<hash>-*` pair a restart below the
//! checkpoint leaves (the future checkpoint and logs it set aside) retires by
//! the same rule, against the database head it rolled back to.
//!
//! What is written per block is a *delta*, not the tree. Serialising the whole
//! forest every time the head moved cost the size of the world state per block:
//! tolerable on a devnet whose state is twenty accounts, and impossible on a
//! chain whose state is tens of gigabytes, where it would mean rewriting all of
//! it every three seconds. So `forest.bin` is a checkpoint and `forest.log`
//! holds the deltas taken since it; the checkpoint is rewritten only when the
//! log has grown past it, which bounds the log at twice the state and makes the
//! amortised cost of a block the size of that block.
//!
//! Startup replays the log onto the checkpoint one delta at a time and stops at
//! the database's head. Stopping matters: the forest follows the canonical
//! chain while the database persists on its own schedule, so the log routinely
//! runs ahead of the head a restarted node finds, and the blocks past it arrive
//! again through the engine.
//!
//! # Rewriting the checkpoint without touching the tree
//!
//! The checkpoint used to be taken from the live forest: stand the tree at the
//! head, clone it, serialise and write it -- the clone under the forest lock,
//! the rest on the canonical follower's task. At the fleet7 bench tier that is
//! a 300-800 MB tree cloned under the lock every 10-50 blocks, ~0.5 s during
//! which the builder's next block and the follower's import both wait, and the
//! move to the head reverts the build in flight so the next computation
//! replays it (loop117: the leader's own import 245-571 ms and its build
//! 713-1029 ms on exactly those blocks, ~4 stalls a window). So the checkpoint
//! is now compacted from the files instead: when the log has outgrown the
//! checkpoint, `forest.log` is renamed to `forest.log.sealed` and a plain
//! thread replays the old checkpoint plus the sealed segment into a new
//! checkpoint -- the same state, by the same replay a restart performs --
//! writes it, and deletes the segment; new deltas go to a fresh `forest.log`
//! meanwhile. The forest lock is never taken. A restart while the segment
//! exists replays checkpoint, segment, log in that order (a delta the
//! checkpoint already covers is skipped, so a crash between the checkpoint's
//! rename and the segment's deletion is harmless) and compacts the segment
//! again. `N42_QMDB_CHECKPOINT_SYNC=1` keeps the old path, and
//! `N42_QMDB_CHECKPOINT_RATIO=<n>` lets the log grow to `n` times the
//! checkpoint before either path runs (default 1).

use n42_twig_core::qmdb_compat::QmdbOps;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};

use alloy_primitives::{Address, B256};
use n42_qmdb_state::{
    BlockChanges, ForestCheckpoint, ForestDelta, ForestSnapshot, PreparedBlock, QmdbForest, Released,
    StateError, StateProofProvider,
};
use n42_twig_core::qmdb_compat::QmdbProof;
use reth_chainspec::ChainSpec;
use tracing::{debug, error, info, warn};

use crate::changes::changes_from_alloc;

const SNAPSHOT_FILE: &str = "forest.bin";
const DELTA_LOG_FILE: &str = "forest.log";
/// The log segment a background compaction is folding into the checkpoint.
const SEALED_LOG_FILE: &str = "forest.log.sealed";
/// The state roots of recently persisted heads, checked against the tree a
/// restart rebuilds ([`HeadRoots`]). A sidecar, so the checkpoint, snapshot
/// and delta-log layouts are unchanged.
const HEAD_ROOTS_FILE: &str = "forest.roots";

/// Below this the log is left to grow even if it has passed the checkpoint.
/// Without a floor, a chain whose state is a few kilobytes would rewrite its
/// checkpoint on almost every block — the very cost this is here to avoid.
const MIN_LOG_BEFORE_CHECKPOINT: u64 = 1 << 20;

/// `N42_QMDB_CHECKPOINT_SYNC=1`: rewrite the checkpoint from the live forest
/// on the canonical follower, as before, instead of compacting the files on a
/// background thread. The A/B's off arm; read once.
fn checkpoint_sync() -> bool {
    #[cfg(test)]
    if FORCE_CHECKPOINT_SYNC.with(std::cell::Cell::get) {
        return true;
    }
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var("N42_QMDB_CHECKPOINT_SYNC").is_ok_and(|v| v == "1"))
}

/// `N42_QMDB_CHECKPOINT_RATIO`: how many times the checkpoint's size the log
/// may reach before the checkpoint is rewritten (default 1: the log is
/// bounded at the size of the state). Bounds the disk at `1 + ratio` times
/// the state and what a restart has to replay at `ratio` times it.
fn checkpoint_ratio() -> u64 {
    static RATIO: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *RATIO.get_or_init(|| {
        std::env::var("N42_QMDB_CHECKPOINT_RATIO")
            .ok()
            .and_then(|v| v.parse().ok())
            .filter(|n| *n > 0)
            .unwrap_or(1)
    })
}

/// `N42_QMDB_COMPACT_NICE`: the compaction thread's nice value (default 10),
/// so its read, replay and write of the whole state yield to the builder and
/// the import on the same cores. 0 leaves it at the process's priority.
#[cfg(target_os = "linux")]
fn compact_nice() -> i32 {
    static NICE: std::sync::OnceLock<i32> = std::sync::OnceLock::new();
    *NICE.get_or_init(|| {
        std::env::var("N42_QMDB_COMPACT_NICE")
            .ok()
            .and_then(|v| v.parse::<i32>().ok())
            .map(|n| n.clamp(0, 19))
            .unwrap_or(10)
    })
}

/// Lowers the calling thread's priority to [`compact_nice`].
fn apply_compact_nice() {
    #[cfg(target_os = "linux")]
    apply_compact_nice_linux();
}

#[cfg(target_os = "linux")]
fn apply_compact_nice_linux() {
    let nice = compact_nice();
    if nice == 0 {
        return;
    }
    // SAFETY: setpriority on the calling thread (PRIO_PROCESS with a thread
    // id) is a plain syscall with no memory effects; a failure leaves the
    // priority as it was.
    unsafe {
        let tid = libc::syscall(libc::SYS_gettid) as libc::id_t;
        libc::setpriority(libc::PRIO_PROCESS, tid, nice);
    }
}

/// `N42_QMDB_RETAIN_DEPTH`: how many blocks below the head the forest keeps
/// its records for (the sorted operations to re-apply a block after a move,
/// and the undo record with the slots it deactivated). The default is the
/// forest's own (16, since 2026-09-13; 64 before). At the bench tier a record
/// is ~30 MB, so 64 of them were ~2 GB a node (loop121's heap profile);
/// HotStuff-2 finality is two views and the persisted head lags the canonical
/// one by a block or two, so the window must only exceed that lag, since
/// persistence walks the records from the persisted head to the block.
fn retain_depth() -> Option<u64> {
    static DEPTH: std::sync::OnceLock<Option<u64>> = std::sync::OnceLock::new();
    *DEPTH.get_or_init(|| {
        std::env::var("N42_QMDB_RETAIN_DEPTH")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .filter(|n| *n >= 2)
    })
}

/// `N42_QMDB_TRIM_TWIGS=0` keeps every twig's leaf nodes; by default a full
/// twig below the retention window keeps only its root and bits, and a proof
/// or a revert into it rehashes its entries (`docs/QMDB_UPGRADE_PLAN.md`,
/// stage 3).
fn trim_twigs() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| n42_env::flag("N42_QMDB_TRIM_TWIGS", true))
}

/// `N42_QMDB_COMPUTE_OFFLOCK=1` (default off): a block's QMDB root
/// (`compute_operations`, `insert_block_operations`,
/// `validate_block_operations`) is computed on the tree leased out of the
/// forest ([`QmdbForest::lease_tree`]): the forest's lock is held to stand
/// the tree at the parent and take it, and again to put it back and file the
/// block, not for the apply and its hashing (33-52 ms a hold at 200k
/// transfers, loop351). Meanwhile `root_of`, renames, the reader's keep and
/// a persisted block's changes are answered without waiting; whatever needs
/// the tree waits for it ([`TREE_FREE_LABELS`]).
fn compute_offlock_env() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| n42_env::flag("N42_QMDB_COMPUTE_OFFLOCK", false))
}

/// `N42_QMDB_CANONICAL_DEFER=1` (default off): a canonical head that
/// arrives while the tree is leased out (`N42_QMDB_COMPUTE_OFFLOCK`) does
/// not wait for it. [`QmdbNodeState::on_canonical`] records the advance
/// under a short hold that needs no tree -- the head (what `head`, `root_of`
/// and the readers see, at once), the canonical number, the records cut
/// below the window -- and the twig trim it owes is done by the lease's
/// return ([`QmdbForest::return_tree`]). The same in-place record (with the
/// trim done in the hold) is used when the tree is here but the catch-up
/// below holds the persistence cursor; with both free the head is persisted
/// at once, as without the switch. The head's delta, the entry file's sync and the log
/// append need the tree (the entry file's writer is inside it) and an
/// fsync, so they go to a catch-up thread ([`QmdbNodeState::settle_canonical`])
/// that persists whatever head the forest stands at by then, chaining the
/// deltas of every head since the persisted one. A head off the tree's path
/// (a branch switch), and the first head before anything is logged, take
/// the waiting path as before. Measured cause: on loop351 E=1
/// `on_canonical` waited ~25 ms behind the lease on most blocks, in the
/// newPayload answer's serial chain.
fn canonical_defer_env() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var("N42_QMDB_CANONICAL_DEFER").is_ok_and(|v| v == "1"))
}

/// `N42_QMDB_SETTLE_WAIT_MS` (default 30000): how long the persistence hook
/// ([`QmdbNodeState::settle_through`], called by the state reader before the
/// database commits a batch) waits for the delta log to reach the batch's last
/// block before it refuses the batch. Read once.
pub fn settle_wait() -> std::time::Duration {
    static MS: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    std::time::Duration::from_millis(*MS.get_or_init(|| {
        n42_env::parse("N42_QMDB_SETTLE_WAIT_MS", 30_000u64)
    }))
}

/// `N42_QMDB_CANONICAL_FATAL` (default on; `0` turns it off): a canonical
/// notification the QMDB log cannot follow
/// ([`QmdbNodeState::is_fatal_canonical_error`]) ends the process instead of
/// being logged. Off restores the old log-and-continue, for benches. Read once.
pub fn canonical_fatal() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| n42_env::flag("N42_QMDB_CANONICAL_FATAL", true))
}

/// `N42_QMDB_PERSIST_BATCH=1` (default off): [`QmdbNodeState::on_persisted`]
/// lists a whole persistence batch's changes (and raises the read view's
/// floor for each) under one hold of the forest's lock, then advances the
/// view block by block outside it, instead of one hold per block.
fn persist_batch_env() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| n42_env::flag("N42_QMDB_PERSIST_BATCH", false))
}

/// The lock labels that never read the tree, so they do not wait for one
/// leased out (`N42_QMDB_COMPUTE_OFFLOCK`): the record bookkeeping (roots,
/// renames, the head, the reader's keep) and the lease's own return. Every
/// other label waits until the tree is back.
const TREE_FREE_LABELS: &[&str] = &[
    "end_run",
    "root_of",
    "rename",
    "head",
    "is_initialized",
    "on_unwound",
    "on_unwinding",
    "release_reader_records",
    "on_persisted_parts",
    "lease_return",
    "on_canonical_defer",
    "filed",
];

/// How often (in persistence calls) the QMDB persist split's running sums
/// are logged at INFO.
const PERSIST_SPLIT_LOG_EVERY: u64 = 64;

/// Where one [`QmdbNodeState::on_persisted`] spent its time, in microseconds:
/// waiting for the forest's lock, holding it, and advancing the read view
/// (listing the changes from shared parts included) outside it.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct PersistSplit {
    /// Waiting for the forest's lock.
    pub lock_wait_us: u64,
    /// Holding it.
    pub lock_hold_us: u64,
    /// Advancing the view outside it.
    pub advance_us: u64,
    /// How many holds that took.
    pub holds: u64,
}

/// What the off-lock root and the batched persistence have done so far
/// ([`QmdbNodeState::offlock_counters`]).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct OfflockCounters {
    /// Roots computed on a leased tree.
    pub leased_roots: u64,
    /// Leased roots whose parent was renamed while the tree was out (filed
    /// on the parent's new hash).
    pub renamed_parents: u64,
    /// Lock takers that waited for a leased tree to come back.
    pub tree_waits: u64,
    /// Persistence holds that could not list the batch from shared parts
    /// (a record without captured offsets, or records not yet flushed) and
    /// fell back to listing it from the tree.
    pub persist_fallbacks: u64,
    /// Persistence calls, and the sums of their splits.
    pub persists: u64,
    /// The sums of the persistence calls' splits.
    pub persist_split: PersistSplit,
    /// Canonical heads recorded without waiting (`N42_QMDB_CANONICAL_DEFER`),
    /// their persistence left to the catch-up thread (and, during a lease,
    /// their trim to the lease's return).
    pub deferred_canonicals: u64,
    /// Deferred renames (`N42_QMDB_RENAME_DEFER`) that failed when the next
    /// holder of the forest applied them: the caller had already been told
    /// [`RenameOutcome::Deferred`].
    pub failed_renames: u64,
}

/// Why a persistence call stops following the database.
enum PersistStop {
    /// The view is already invalid.
    Invalid,
    /// The view is invalidated for this reason.
    Invalidate(&'static str),
}

/// A persisted block's changes, listed with the floor they raised.
type Listed = (u64, B256, Vec<([u8; 32], Option<u64>)>, crate::read_view::Raised);

/// The forest with the configured record retention and twig trimming.
fn with_configured_retention(forest: QmdbForest) -> QmdbForest {
    let forest = forest.with_twig_trimming(trim_twigs());
    match retain_depth() {
        Some(depth) => forest.with_retain_depth(depth),
        None => forest,
    }
}

/// `N42_QMDB_ENTRY_FILE=1`: the tree's entries live in `qmdb/entries.log`
/// instead of the heap (`docs/QMDB_ENTRY_LOG.md`, step 1). Off until a round
/// reads it. The file is recreated from the checkpoint and the log at every
/// start, so it is state the node can lose.
/// `N42_QMDB_READS`: whether the node builds the QMDB read view (`verify`,
/// `on`); unset or `off` builds nothing.
fn read_view_env() -> bool {
    std::env::var("N42_QMDB_READS").is_ok_and(|v| !v.is_empty() && v != "off")
}

/// How far below the canonical head the forest keeps a block's record for the
/// read view (`QmdbForest::set_reader_keep_cap`).
///
/// The keep is memory -- a block's operations and undo, ~30 MB at the fleet7
/// bench tier, so 64 blocks is ~2 GB and 1024 would be ~30 GB were the node
/// ever that far behind; in practice persistence runs 17-18 blocks back and the
/// deep end of the range is reached only during a stall. What the cap buys by
/// being small is that memory; what it costs when it bites is the view itself,
/// since a pruned record cannot be listed when the database finally persists
/// that block and the view is invalidated for good. With the hashed tables off
/// that is fatal to the node -- the next read the view cannot answer refuses a
/// block, and its descendants follow (loop183 V2a: a 33 s persistence stall,
/// the chain 68 blocks past the view, 29 refused blocks). So the cap is 1024
/// with the tables off and the default 64 with them on, and
/// `N42_QMDB_READER_KEEP_CAP=<blocks>` overrides either.
fn reader_keep_cap_env() -> u64 {
    static CAP: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *CAP.get_or_init(|| {
        std::env::var("N42_QMDB_READER_KEEP_CAP")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or_else(|| {
                if reth_storage_api::n42_state::hashed_tables_off() {
                    TABLES_OFF_READER_KEEP_CAP
                } else {
                    n42_qmdb_state::READER_KEEP_CAP
                }
            })
    })
}

/// The reader keep cap with the hashed tables off; see [`reader_keep_cap_env`].
const TABLES_OFF_READER_KEEP_CAP: u64 = 1024;

/// How many canonical blocks apart the reader's lag is logged, so a leg's log
/// carries its history rather than only its accidents.
const READER_LAG_LOG_EVERY: u64 = 64;

/// A release at least this many block records deep is logged at INFO (the
/// first head move after a persistence batch); smaller ones at DEBUG.
const RELEASE_LOG_RECORDS: usize = 4;

/// Frees what a head move took out of the forest ([`Released`]) on a thread
/// of its own, after the forest's lock is released: neither the lock nor the
/// caller -- the canonical follower, a tokio task -- waits for the frees.
///
/// After a persistence batch the reader's keep moves by the whole batch, and
/// the next head move drops ~44 blocks of 163,000 operations (a value
/// allocation apiece), their undos and thousands of 128 KiB twig trees. Freed
/// under the lock, that held every QMDB root behind it for 300-975 ms every
/// ~44 blocks (loop291 P100): the leader's own block reached its engine a
/// second late (`own block imported by header round_trip_ms=1003`) and the
/// chained child's seal waited 600-670 ms for the parent's fields.
fn release_off_lock(head: u64, released: Released) {
    use std::sync::mpsc::SyncSender;
    use std::sync::OnceLock;
    static RELEASER: OnceLock<Option<SyncSender<(u64, Released)>>> = OnceLock::new();
    if released.is_empty() {
        return;
    }
    let releaser = RELEASER.get_or_init(|| {
        let (sender, receiver) = std::sync::mpsc::sync_channel::<(u64, Released)>(2);
        std::thread::Builder::new()
            .name("n42-qmdb-release".into())
            .spawn(move || {
                n42_core_layout::background_thread();
                for (head, released) in receiver {
                    let (records, twigs, operations) = (released.records(), released.twigs(), released.operations());
                    let started = std::time::Instant::now();
                    drop(released);
                    let free_ms = started.elapsed().as_millis() as u64;
                    if records >= RELEASE_LOG_RECORDS {
                        info!(target: "n42.qmdb", head, records, twigs, operations, free_ms, "freed the QMDB records a head move released, off the forest's lock");
                    } else {
                        debug!(target: "n42.qmdb", head, records, twigs, operations, free_ms, "freed the QMDB records a head move released, off the forest's lock");
                    }
                }
            })
            .ok()
            .map(|_| sender)
    });
    // Without the thread (it could not be spawned, or it is gone) the frees
    // happen here: still after the forest's lock is released.
    if let Some(sender) = releaser {
        drop(try_queue_release(sender, (head, released)));
    }
}

// A full retirement queue must not retain an unbounded forest history.
// Return ownership for inline disposal, always after the forest lock is gone.
fn try_queue_release<T: Send>(sender: &std::sync::mpsc::SyncSender<T>, value: T) -> Option<T> {
    match sender.try_send(value) {
        Ok(()) => None,
        Err(std::sync::mpsc::TrySendError::Full(value) | std::sync::mpsc::TrySendError::Disconnected(value)) => Some(value),
    }
}

fn entry_file_enabled() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| n42_env::flag("N42_QMDB_ENTRY_FILE", false))
}

const ENTRY_FILE: &str = "entries.log";
/// The file-mode checkpoint: the cursor and the active bits, no entries.
const CKPT_FILE: &str = "forest.ckpt";

/// Why the node's QMDB state could not be used.
#[derive(Debug, thiserror::Error)]
pub enum NodeStateError {
    /// A portable snapshot could not be used.
    #[error("portable QMDB snapshot: {0}")]
    Portable(String),
    /// The persisted tree has compacted twigs, whose dead slots keep only
    /// their leaf hash, and a v1 portable snapshot is the complete slot log
    /// that its verifier hashes slot by slot (`docs/QMDB_COMPACTION_DESIGN.md`
    /// 3.2, the 2026-10-28 consequence): a compacting node is a pruned node.
    #[error(
        "QMDB slot {slot} keeps only its leaf hash (a compacted twig): a v1 portable snapshot needs every slot's key \
         and value, so export v2 (`--format v2`, the tombstone layout) or v1 from a node that runs with compaction \
         off (an archive node)"
    )]
    PortableCompacted {
        /// The first hash-only slot.
        slot: u64,
    },
    /// Nothing has restored the trees yet. See the module docs.
    #[error("QMDB state is not initialised; the node cannot compute state roots yet")]
    Uninitialised,
    /// The snapshot on disk names a different head than the database.
    ///
    /// Behind means blocks were committed that the forest never saw; ahead
    /// means the database was rolled back under it. Neither can be repaired
    /// by replay here, since replaying needs the trees this node is missing.
    #[error(
        "QMDB snapshot is at block {snapshot_number} ({snapshot_hash}) but the database head is \
         block {head_number} ({head_hash}); the forest cannot be rebuilt from execution state"
    )]
    SnapshotMismatch {
        /// Where the snapshot stands.
        snapshot_number: u64,
        /// Its hash.
        snapshot_hash: B256,
        /// Where the database stands.
        head_number: u64,
        /// Its hash.
        head_hash: B256,
    },
    /// No snapshot, and the database is past genesis.
    #[error(
        "no QMDB snapshot at {path} and the database head is block {head_number}; a QMDB chain \
         cannot start from execution state alone"
    )]
    NoSnapshot {
        /// Where the snapshot was looked for.
        path: PathBuf,
        /// The database head.
        head_number: u64,
    },
    /// The genesis alloc produced a root other than the one in the genesis
    /// header — the chain spec was not built for QMDB.
    #[error(
        "genesis alloc has QMDB root {computed} but the genesis header carries {header}; \
         the chain spec must declare stateScheme \"qmdb\" so its genesis is built for QMDB"
    )]
    GenesisRootMismatch {
        /// What the alloc hashes to.
        computed: B256,
        /// What the header says.
        header: B256,
    },
    /// The trees themselves refused an operation.
    #[error(transparent)]
    State(StateError),
    /// The forest is unusable ([`QmdbForest::poison`]): a failed or panicked
    /// mutation left the tree where the forest does not believe it stands,
    /// so no state root is computed again. Any panic under the forest's lock
    /// poisons it, a read-only one (a proof, a listing) included. A restart
    /// rebuilds the tree from the checkpoint and the log.
    ///
    /// Today this is a stall, not an exit: the process stays up, every root
    /// and persistence call fails with this error, and the poisoning is
    /// logged once at error level ([`QmdbNodeState::poisoned`] reports it to
    /// a health check). Whether the node should exit on the first one is an
    /// open policy item.
    #[error("QMDB forest is poisoned and computes no roots: {0}")]
    Poisoned(String),
    /// The snapshot file could not be read or written.
    #[error("QMDB snapshot at {path}: {source}")]
    Io {
        /// The file.
        path: PathBuf,
        /// What went wrong.
        source: std::io::Error,
    },
    /// The snapshot file did not decode.
    #[error("QMDB snapshot at {path} is unreadable: {source}")]
    Decode {
        /// The file.
        path: PathBuf,
        /// What went wrong.
        source: bincode::Error,
    },
    /// The execution frontier required by a deferred checkpoint is unavailable or corrupt.
    #[error("QMDB deferred recovery: {0}")]
    RecoveryFrontier(String),
    /// The persistence hook ([`QmdbNodeState::settle_through`]) could not
    /// make the delta log durable through a block the database was about to
    /// commit: the canonical notification for it had not reached the forest,
    /// or the log append kept failing, until the deadline. The batch is
    /// refused, so the database never stands past the log (which a restart
    /// would refuse as [`Self::SnapshotMismatch`]).
    #[error(
        "the QMDB delta log is not settled through block {number} ({hash}) after {waited_ms} ms \
         (forest head {forest_head:?}): {reason}"
    )]
    PersistUnsettled {
        /// The batch's last block.
        number: u64,
        /// Its hash.
        hash: B256,
        /// How long the hook waited.
        waited_ms: u64,
        /// Where the forest's canonical head stood at the deadline.
        forest_head: Option<u64>,
        /// The last settle error, or why the block was not covered.
        reason: String,
    },
    /// The tree a restart rebuilt from the checkpoint, the log and the entry
    /// file does not have the root recorded when that head was persisted: a
    /// corrupt or mismatched entry file, checkpoint or log. Refused rather
    /// than proposed or attested to.
    #[error(
        "the QMDB tree restored at block {number} ({hash}) has root {restored}, but the root recorded \
         when that head was persisted is {recorded}; the entry file, checkpoint or log is corrupt"
    )]
    RestoredRootMismatch {
        /// The restored head's number.
        number: u64,
        /// Its hash.
        hash: B256,
        /// The root recorded when it was persisted.
        recorded: B256,
        /// The root of the rebuilt tree.
        restored: B256,
    },
    /// The entries kept of the head's branch could not be written back.
    #[error(
        "the QMDB entries kept for the database's head, block {number} ({hash}), could not be written back into the \
         entry file: {why}. The node does not start on this directory. Start it again when the cause is gone; if it \
         cannot be removed, rebuild the node in a new directory"
    )]
    KeptEntries {
        /// The head's number.
        number: u64,
        /// Its hash.
        hash: B256,
        /// What went wrong.
        why: String,
    },
    /// Nothing tells the root of the head's state, and the log shows that the
    /// tree stood on another branch.
    #[error(
        "the state restored at block {number} ({hash}) cannot be checked ({reason}), and the QMDB log holds another \
         block at or below that height, whose entries may stand in its place. The node does not start on this \
         directory. If a file of the qmdb directory is missing, put it back and start again; otherwise rebuild the \
         node in a new directory"
    )]
    UncheckedBranch {
        /// The head's number.
        number: u64,
        /// Its hash.
        hash: B256,
        /// Why there is no root to check against.
        reason: String,
    },
    /// An import into this datadir did not finish, or was refused.
    #[error("{0}")]
    ImportUnusable(String),
    /// The first start after an import found no usable record of the
    /// imported head's root, so what it loaded cannot be checked.
    #[error(
        "the first start after the import of block {number} ({hash}) cannot check the state it loaded: {reason}; {}",
        crate::import_sign::WAY_OUT
    )]
    ImportUnchecked {
        /// The imported head's number.
        number: u64,
        /// Its hash.
        hash: B256,
        /// Why there is nothing to compare with.
        reason: String,
    },
    /// What an import wrote does not load back as what it imported.
    #[error("the import of block {number} ({hash}) does not load back from disk: {reason}")]
    ImportReload {
        /// The imported head's number.
        number: u64,
        /// Its hash.
        hash: B256,
        /// What differs.
        reason: String,
    },
    /// QMDB history (`N42_QMDB_HISTORY`) is misconfigured or could not be
    /// opened: refused at start rather than run without it.
    #[error("QMDB history: {0}")]
    History(String),
}

/// The state roots of the last [`HeadRoots::SLOTS`] persisted heads, in a
/// fixed ring of checksummed records (`[number][hash][root][digest]`, the
/// record of block `n` at slot `n % SLOTS`), rewritten in place as heads are
/// persisted and fdatasynced once per persistence batch
/// ([`QmdbNodeState::settle_through`]), off the block path: it is a check,
/// not state, but one a power cut would otherwise take the last seconds of,
/// which is exactly when a restart needs it. A restart compares
/// the rebuilt tree's root with the record of its head, when there is a
/// whole one for that very head (a crash can lose recent records, and an
/// older datadir has none: the check is then skipped with a warning).
struct HeadRoots;

impl HeadRoots {
    const SLOTS: u64 = 1024;
    const RECORD: usize = 8 + 32 + 32 + 4;

    fn encode(number: u64, hash: B256, root: B256) -> [u8; Self::RECORD] {
        let mut record = [0u8; Self::RECORD];
        record[..8].copy_from_slice(&number.to_le_bytes());
        record[8..40].copy_from_slice(hash.as_slice());
        record[40..72].copy_from_slice(root.as_slice());
        let digest = alloy_primitives::keccak256(&record[..72]);
        record[72..].copy_from_slice(&digest[..4]);
        record
    }

    /// Records `heads` (number, hash, root).
    fn write(path: &Path, heads: &[(u64, B256, B256)]) -> std::io::Result<()> {
        use std::io::{Seek, SeekFrom, Write};
        if heads.is_empty() {
            return Ok(());
        }
        let mut file = std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(path)?;
        for (number, hash, root) in heads {
            file.seek(SeekFrom::Start((number % Self::SLOTS) * Self::RECORD as u64))?;
            file.write_all(&Self::encode(*number, *hash, *root))?;
        }
        Ok(())
    }

    /// Makes the records written so far durable; no file is nothing to sync.
    fn sync(path: &Path) -> std::io::Result<()> {
        match std::fs::OpenOptions::new().write(true).open(path) {
            Ok(file) => file.sync_data(),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error),
        }
    }

    /// The root recorded for `(number, hash)`, if a whole record of that
    /// very head is there.
    fn read(path: &Path, number: u64, hash: B256) -> std::io::Result<Option<B256>> {
        use std::io::{Read, Seek, SeekFrom};
        let mut file = match std::fs::File::open(path) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        let at = (number % Self::SLOTS) * Self::RECORD as u64;
        if file.metadata()?.len() < at + Self::RECORD as u64 {
            return Ok(None);
        }
        let mut record = [0u8; Self::RECORD];
        file.seek(SeekFrom::Start(at))?;
        file.read_exact(&mut record)?;
        let digest = alloy_primitives::keccak256(&record[..72]);
        if record[72..] != digest[..4]
            || record[..8] != number.to_le_bytes()
            || record[8..40] != hash.as_slice()[..]
        {
            return Ok(None);
        }
        Ok(Some(B256::from_slice(&record[40..72])))
    }
}

impl From<StateError> for NodeStateError {
    fn from(err: StateError) -> Self {
        match err {
            StateError::Poisoned(reason) => Self::Poisoned(reason),
            err => Self::State(err),
        }
    }
}

/// Recovers the forest's guard from a poisoned lock and poisons the forest
/// itself: a panic while the lock was held interrupted whatever held it --
/// an apply, an undo, a move -- part way, so the tree no longer stands
/// where the forest believes it does. Only the forest's lock is treated
/// this way; the side locks (metrics, holder labels, rename queue) recover
/// with `into_inner` as before.
fn poisoned_forest_guard<'a>(
    poisoned: std::sync::PoisonError<MutexGuard<'a, Option<QmdbForest>>>,
    label: &'static str,
) -> MutexGuard<'a, Option<QmdbForest>> {
    let mut guard = poisoned.into_inner();
    if let Some(forest) = guard.as_mut() {
        forest.poison(format!("the forest lock was poisoned by a panic under it (found by {label})"));
    }
    guard
}

/// Answers the committed block's number for the build guard
/// ([`QmdbNodeState::set_committed_source`]); `None` when not known.
pub type CommittedSource = std::sync::Arc<dyn Fn() -> Option<u64> + Send + Sync>;

/// The committed block's number as the build guard reads it from the
/// forkchoice's `safe` block number and the deferred-execution depth.
///
/// Under the `split` settlement tags `safe` is the block whose execution a
/// committed child carries, so the committed block is `safe + depth` once
/// the chain is past `depth` blocks. Until then `safe` stays at the genesis
/// floor (the driver's `set_floor`) and the committed block is anywhere in
/// `0..=depth`: genesis itself right after start. Taking `0 + depth` there
/// refused the leader's build on genesis (its high-QC block) after a view-1
/// timeout whose own block a build ahead had made canonical, for the whole
/// tenure (devnet f5g1-seal2 / j-seal2). At the genesis floor the guard
/// takes the committed block as genesis: it only lets a stale build within
/// the first `depth` blocks through, where the forest holds no more.
pub const fn committed_floor(safe: u64, depth: u64) -> u64 {
    if safe == 0 { 0 } else { safe.saturating_add(depth) }
}

/// [`committed_floor`] for either settlement-tags mode. Under the `legacy`
/// tags (`N42_SETTLEMENT_TAGS=legacy`) `safe` is the committed block itself,
/// so the floor is `safe` and the depth plays no part: `safe + depth` would
/// refuse the certified blocks above the committed one, which the next
/// leader may build on.
pub const fn committed_floor_for(safe: u64, depth: u64, legacy: bool) -> u64 {
    if legacy { safe } else { committed_floor(safe, depth) }
}

struct Inner {
    forest: Mutex<Option<QmdbForest>>,
    /// The entry-file compaction's schedule (`crate::entry_compaction`).
    entry_compaction: Arc<crate::entry_compaction::EntryCompaction>,
    /// Serialises the bounded checkpoint-parent sidecar's atomic replacements.
    frontier_write: Mutex<()>,
    #[allow(clippy::type_complexity)] // hot-path callback field; its type is kept inline
    durable_head_reader: Mutex<Option<Arc<dyn Fn() -> Option<u64> + Send + Sync>>>,
    /// The label the forest's lock was last taken for ([`QmdbNodeState::lock_as`]),
    /// read by a caller that has to wait to say whom it waited for.
    forest_holder: Mutex<&'static str>,
    /// Renames queued by [`QmdbNodeState::rename_or_defer`] while another
    /// caller held the forest, applied in order by the next holder
    /// ([`QmdbNodeState::lock_as`]) before it touches the forest.
    pending_renames: Mutex<Vec<PendingRename>>,
    /// How many renames are queued, so a lock taker skips the queue's mutex
    /// when there are none.
    pending_rename_count: std::sync::atomic::AtomicUsize,
    /// Deferred renames that failed while their sealed hash was not filed,
    /// kept (at most [`RENAME_ALIASES_KEPT`]) as `from -> to` aliases and
    /// tried again when the next renames are drained and when a root lookup
    /// misses ([`QmdbNodeState::root_of`]), so a block filed under `from`
    /// after its rename was queued still resolves under the sealed hash.
    rename_aliases: Mutex<Vec<PendingRename>>,
    /// How many aliases are kept, so a lookup skips their mutex when none are.
    rename_alias_count: std::sync::atomic::AtomicUsize,
    /// Deferred renames that failed when they were drained.
    failed_renames: std::sync::atomic::AtomicU64,
    /// The last roots' splits, by key ([`QmdbNodeState::take_root_split`]).
    root_splits: Mutex<std::collections::VecDeque<(B256, RootSplit)>>,
    chain: Arc<ChainSpec>,
    dir: PathBuf,
    /// Where the delta log stands: the append cursor the next delta will be
    /// taken against, how many bytes of log lie after the checkpoint, and how
    /// big that checkpoint was. Held beside the forest rather than inside it,
    /// because none of it is state — it is bookkeeping about a file.
    persist: Mutex<PersistCursor>,
    /// The background compaction's thread, kept so a test (or a shutdown)
    /// can wait for it. Only ever one: the cursor's `compacting` flag stops a
    /// second from starting while it runs.
    compaction: Mutex<Option<std::thread::JoinHandle<()>>>,
    /// The entries live in `entries.log` and the checkpoint is `forest.ckpt`
    /// (`N42_QMDB_ENTRY_FILE=1`, or the constructor's choice).
    entry_file: bool,
    /// The highest block announced as being persisted (`on_persisted`).
    announced: std::sync::atomic::AtomicU64,
    /// The root kept with the entries of the head this run started at.
    kept_root: std::sync::OnceLock<((u64, B256), B256)>,
    /// The view answering state reads for the database's persisted block,
    /// built at initialisation in file mode when wanted.
    read_view: std::sync::OnceLock<Arc<crate::read_view::QmdbReadView>>,
    /// Whether `initialize` builds the read view (`N42_QMDB_READS` set to
    /// anything but `off`, or `set_read_view_wanted`).
    read_view_wanted: std::sync::atomic::AtomicBool,
    /// How far below the canonical head the forest keeps records for the view
    /// ([`reader_keep_cap_env`], or `set_reader_keep_cap`).
    reader_keep_cap: std::sync::atomic::AtomicU64,
    /// The canonical head's number, kept here so the reader's lag can be read
    /// without taking the forest's lock.
    canonical_number: std::sync::atomic::AtomicU64,
    /// The highest lag threshold the reader-lag warning has fired at, 0 for
    /// none; see [`QmdbNodeState::note_reader_lag`].
    lag_warned: std::sync::atomic::AtomicU64,
    /// The canonical number the last periodic lag line was logged at.
    lag_logged_at: std::sync::atomic::AtomicU64,
    /// What the compactions have cost so far: how many ran, the last one's
    /// checkpoint size and wall time, and the sum of those times. The log
    /// line carries the same numbers; these are here so a bench can show the
    /// growth without a log to parse.
    compactions: std::sync::atomic::AtomicU64,
    compaction_bytes: std::sync::atomic::AtomicU64,
    compaction_ms: std::sync::atomic::AtomicU64,
    compaction_ms_total: std::sync::atomic::AtomicU64,
    /// The last compaction's phases: read, replay, encode, write, sync.
    compaction_phases: Mutex<[u64; 5]>,
    /// Signalled (with the forest's mutex) when a leased tree comes back.
    tree_back: std::sync::Condvar,
    /// Run once inside the next lease, just before its computation, on the
    /// computing thread: a test's way to act while the tree is out.
    #[cfg(test)]
    during_lease: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    /// Run once between the next filing's look for the block and what follows
    /// from it, with no lock held.
    #[cfg(test)]
    after_look: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    /// `N42_QMDB_COMPUTE_OFFLOCK`, or `set_compute_offlock`.
    compute_offlock: std::sync::atomic::AtomicBool,
    /// Whether a build on an ancestor of the canonical head is refused
    /// ([`QmdbNodeState::set_refuse_stale_builds`]).
    refuse_stale_builds: std::sync::atomic::AtomicBool,
    /// The committed block's number for that guard
    /// ([`QmdbNodeState::set_committed_source`]).
    committed_source: std::sync::RwLock<Option<CommittedSource>>,
    /// `N42_QMDB_PERSIST_BATCH`, or `set_persist_batch`.
    persist_batch: std::sync::atomic::AtomicBool,
    /// `N42_QMDB_CANONICAL_DEFER`, or `set_canonical_defer`.
    canonical_defer: std::sync::atomic::AtomicBool,
    /// Heads recorded without waiting so far.
    deferred_canonicals: std::sync::atomic::AtomicU64,
    /// Something has been logged (a checkpoint exists), so a head can be
    /// recorded and its persistence left to the catch-up thread.
    logged: std::sync::atomic::AtomicBool,
    /// Wakes the catch-up thread ([`QmdbNodeState::settle_canonical`]);
    /// one pending wake is enough, since it persists the newest head.
    catch_up: std::sync::OnceLock<std::sync::mpsc::SyncSender<()>>,
    /// [`OfflockCounters`], field by field.
    leased_roots: std::sync::atomic::AtomicU64,
    renamed_parents: std::sync::atomic::AtomicU64,
    tree_waits: std::sync::atomic::AtomicU64,
    persist_fallbacks: std::sync::atomic::AtomicU64,
    persists: std::sync::atomic::AtomicU64,
    persist_wait_us: std::sync::atomic::AtomicU64,
    persist_hold_us: std::sync::atomic::AtomicU64,
    persist_advance_us: std::sync::atomic::AtomicU64,
    persist_holds: std::sync::atomic::AtomicU64,
    /// Who held the forest's lock and its tree, and who waited
    /// ([`crate::occupancy`]).
    occupancy: crate::occupancy::Occupancy,
    /// Why this run's restored tree was not checked against a recorded
    /// root, if it was not ([`QmdbNodeState::unchecked_restart`]).
    unchecked_restart: std::sync::OnceLock<String>,
    /// The head header's own state root, when its chain's headers carry it
    /// ([`QmdbNodeState::expect_head_root`]): the check a restart falls back
    /// on when `forest.roots` has no record of that head.
    head_header_root: std::sync::OnceLock<((u64, B256), B256)>,
    /// No sign of an import ([`crate::import_sign`]) is left to remove.
    import_settled: std::sync::atomic::AtomicBool,
    /// What `N42_QMDB_HISTORY` asked for (an unparsable value is refused at
    /// initialisation); overridable before it ([`QmdbNodeState::set_history_mode`]).
    history_mode: Mutex<Result<crate::history::HistoryMode, String>>,
    /// TEST ONLY: the mislabel injector ([`QmdbNodeState::arm_test_mislabel`]),
    /// handed to every forest this state installs.
    #[cfg(feature = "test-hooks")]
    test_mislabel: Mutex<Option<n42_qmdb_state::test_mislabel::TestMislabel>>,
    /// The history, once opened by initialisation.
    history: std::sync::OnceLock<Arc<crate::history::QmdbHistory>>,
    /// History tuning set in code (tests); `None`: from the environment.
    history_config: Mutex<Option<crate::history::HistoryConfig>>,
}

/// A rename queued by [`QmdbNodeState::rename_or_defer`].
#[derive(Debug, Clone, Copy)]
struct PendingRename {
    from: B256,
    alternate: Option<B256>,
    to: B256,
    queued_at: std::time::Instant,
}

/// What [`QmdbNodeState::rename_or_defer`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RenameOutcome {
    /// The lock was free and the rename ran.
    Applied,
    /// The lock was held; the rename is queued for its next holder.
    Deferred,
}

/// Moves the record under `from` (or, when nothing is filed there, under
/// `alternate`) to `to`.
fn apply_rename(forest: &mut QmdbForest, rename: &PendingRename) -> Result<(), StateError> {
    match forest.rename(rename.from, rename.to) {
        Ok(()) => Ok(()),
        Err(err) => match rename.alternate {
            Some(under) if under != rename.to && under != rename.from => forest.rename(under, rename.to),
            _ => Err(err),
        },
    }
}

/// A block that [`QmdbNodeState::restore_below_head`] left out, and why.
pub type LeftOut = ((u64, B256), String);

/// Removes a file that may not exist (an old log, a folded segment): a
/// missing file is the expected case, any other failure is logged with the
/// path, since the file then stays beside a checkpoint that supersedes it.
fn remove_file_logged(path: impl AsRef<Path>) {
    let path = path.as_ref();
    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => warn!(target: "n42.qmdb", %error, path = %path.display(), "could not remove a superseded QMDB file"),
    }
}

/// A forest-lock wait or hold longer than this is logged at WARN
/// (`forest lock waited` / `forest lock held`, with the holder's label).
pub const FOREST_LOCK_WARN_MS: u64 = 20;

/// Runs a root's apply on `pool` when one is given, else here.
fn on_apply_pool<R: Send>(pool: Option<&rayon::ThreadPool>, apply: impl FnOnce() -> R + Send) -> R {
    match pool {
        Some(pool) => pool.install(apply),
        None => apply(),
    }
}

/// How many roots' splits [`QmdbNodeState::take_root_split`] can still find.
const ROOT_SPLITS_KEPT: usize = 32;

/// How many failed deferred renames are kept as aliases; past this the
/// oldest is dropped.
const RENAME_ALIASES_KEPT: usize = 64;

/// The forest's lock, taken for a label ([`QmdbNodeState::lock_as`]); a
/// hold over [`FOREST_LOCK_WARN_MS`] is logged when it is dropped.
struct ForestGuard<'a> {
    guard: MutexGuard<'a, Option<QmdbForest>>,
    inner: &'a Inner,
    label: &'static str,
    acquired: std::time::Instant,
    waited_ms: u64,
    held_by: &'static str,
}

impl std::ops::Deref for ForestGuard<'_> {
    type Target = Option<QmdbForest>;
    fn deref(&self) -> &Self::Target {
        &self.guard
    }
}

impl std::ops::DerefMut for ForestGuard<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.guard
    }
}

impl Drop for ForestGuard<'_> {
    fn drop(&mut self) {
        let held = self.acquired.elapsed();
        self.inner.occupancy.hold(self.label, held);
        self.inner.occupancy.maybe_log(self.inner.canonical_number.load(std::sync::atomic::Ordering::Relaxed));
        let ms = held.as_millis() as u64;
        if ms > FOREST_LOCK_WARN_MS {
            warn!(target: "n42.qmdb", label = self.label, ms, "forest lock held");
        }
    }
}

/// Sorts `ops` and, under `N42_QMDB_PARALLEL_APPLY`, takes their leaf hashes:
/// what the leased compute does before its lease, for a caller that does it
/// earlier and hands the hashes to
/// [`QmdbNodeState::compute_operations_with_leaves`] (`N42_ROOT_OPS_BEFORE_GATE`).
/// Reads nothing but `ops`.
pub fn sort_and_hash_leaves(ops: &mut QmdbOps) -> Option<n42_twig_core::qmdb_compat::LeafHashes> {
    if !ops.is_sorted() {
        ops.sort();
    }
    n42_twig_core::qmdb_compat::parallel_apply().then(|| n42_twig_core::qmdb_compat::LeafHashes::of(ops))
}

/// Fills a computed root's split from the forest's last computation.
const fn fill_split(forest: &QmdbForest, split: &mut RootSplit, publish_us: u64) {
    let (move_us, phases) = forest.last_compute();
    split.computed = true;
    split.move_ms = move_us / 1000;
    split.apply_ms = (phases.sort_us + phases.leaves_us + phases.retire_us + phases.writes_us + phases.index_us) / 1000;
    split.hash_ms = (phases.rehash_us + phases.root_us) / 1000;
    split.append_faults = phases.writes_faults;
    split.faults_entries = phases.entries_faults;
    split.faults_offsets = phases.offsets_faults;
    split.faults_index = phases.index_faults;
    split.faults_bits = phases.bits_faults;
    split.faults_twigs = phases.twigs_faults;
    split.faults_undo = phases.undo_faults;
    split.faults_tmp = phases.tmp_faults;
    split.publish_ms = publish_us / 1000;
    (split.sort_us, split.leaves_us, split.retire_us, split.writes_us) =
        (phases.sort_us, phases.leaves_us, phases.retire_us, phases.writes_us);
    (split.index_us, split.rehash_us, split.root_us) = (phases.index_us, phases.rehash_us, phases.root_us);
    (split.twigs, split.dirty_twigs) = (phases.twigs as u64, phases.dirty_twigs as u64);
    (split.note_us, split.delta_us, split.apply_total_us) = forest.last_compute_tail();
    split.undo_us = phases.undo_us;
}

/// Where one QMDB root spent its time ([`QmdbNodeState::take_root_split`]).
/// The hashing of the touched twigs and the upper tree is `hash_ms`; the rest
/// of the apply (leaf hashes, slot lookups, undo, retire, writes, index) is
/// `apply_ms`. The faults are the computing thread's own (its pool's are not
/// counted); `majflt` is the whole process's major faults over the root.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RootSplit {
    /// Whether a root was computed (a block already held answers without).
    pub computed: bool,
    /// The wait for the forest's lock.
    pub lock_wait_ms: u64,
    /// The label that held the lock when the wait began ("" for none).
    pub held_by: &'static str,
    /// Standing the tree at the parent.
    pub move_ms: u64,
    /// The apply without its hashing.
    pub apply_ms: u64,
    /// Rehashing the touched twigs and the upper tree.
    pub hash_ms: u64,
    /// Filing the block's record (zero for a producer's compute).
    pub publish_ms: u64,
    /// Minor and major faults of the computing thread.
    pub faults: u64,
    /// Major faults of the whole process over the root.
    pub majflt: u64,
    /// Twigs opened without a pooled leaf tree.
    pub twig_pool_misses: u64,
    /// Fresh twig trees the prefault thread allocated over the root
    /// (`n42_twig_core::prefault`).
    pub twig_pool_refills: u64,
    /// The computing thread's faults in the apply's structural writes (the
    /// entry appends, the new twigs, the leaves), part of `faults`.
    pub append_faults: u64,
    /// `append_faults` by structure (`n42_twig_core::qmdb_compat::ApplyPhases`):
    /// the record bytes copied into the entry file's tail buffer.
    pub faults_entries: u64,
    /// See `faults_entries`: the entry offsets' segments.
    pub faults_offsets: u64,
    /// The key index's removals and inserts on the computing thread.
    pub faults_index: u64,
    /// See `faults_entries`: the entries' active bits.
    pub faults_bits: u64,
    /// See `faults_entries`: the twigs (new trees, leaves, bits).
    pub faults_twigs: u64,
    /// See `faults_entries`: the undo record's appended keys.
    pub faults_undo: u64,
    /// See `faults_entries`: the block's temporaries.
    pub faults_tmp: u64,
    /// Records the root appended into entry-file buffer pages the populate
    /// thread had not reached yet.
    pub append_behind: u64,
    /// How far the append populate is behind the window last asked for, in
    /// MiB, when the root finished.
    pub populate_lag_mb: u64,
    /// Entry-file chunks sealed during the root, and what they took.
    pub seals: u64,
    /// See `seals`.
    pub seal_ms: u64,
    /// The apply by phase, microseconds (`n42_twig_core::qmdb_compat::ApplyPhases`):
    /// the duplicate check and sort, the leaf hashes and slot lookups (pool),
    /// the undo and the retirement (pool), the serial structural writes, the
    /// index inserts (per shard on the pool), the twigs' rehash and the root.
    pub sort_us: u64,
    /// See `sort_us`.
    pub leaves_us: u64,
    /// See `sort_us` (the undo is inside it).
    pub retire_us: u64,
    /// See `sort_us`.
    pub writes_us: u64,
    /// See `sort_us`.
    pub index_us: u64,
    /// See `sort_us`.
    pub rehash_us: u64,
    /// See `sort_us`.
    pub root_us: u64,
    /// Twigs in the tree at the root read.
    pub twigs: u64,
    /// Twigs the block marked for a rehash.
    pub dirty_twigs: u64,
    /// After the apply, under the lock: the move's bookkeeping and the
    /// block's delta, microseconds.
    pub note_us: u64,
    /// See `note_us`.
    pub delta_us: u64,
    /// The apply's whole call, microseconds: its phases and what lies
    /// between them (the undo record's start, the sortedness check, the
    /// scratch's recycling).
    pub apply_total_us: u64,
    /// Of `retire_us`: the undo record's lists, microseconds.
    pub undo_us: u64,
}

/// The counters a [`RootSplit`] is the difference of.
struct RootCounters {
    thread_faults: u64,
    process_majflt: u64,
    twig_pool_misses: u64,
    twig_pool_refills: u64,
    append_behind: u64,
    seals: u64,
    seal_us: u64,
}

impl RootCounters {
    fn now() -> Self {
        let (seals, seal_us) = n42_twig_core::entry_store::seal_stats();
        #[cfg(target_os = "linux")]
        let (thread_faults, _) = rusage(libc::RUSAGE_THREAD);
        // Other platforms do not expose Linux's per-thread fault counters.
        #[cfg(not(target_os = "linux"))]
        let thread_faults = 0;
        let (_, process_majflt) = rusage(libc::RUSAGE_SELF);
        Self {
            thread_faults,
            process_majflt,
            twig_pool_misses: n42_twig_core::qmdb_compat::twig_pool_misses(),
            twig_pool_refills: n42_twig_core::qmdb_compat::twig_pool_refills(),
            append_behind: n42_twig_core::prefault::append_populate_stats().0,
            seals,
            seal_us,
        }
    }

    fn finish(self, split: &mut RootSplit) {
        let now = Self::now();
        split.faults = now.thread_faults.saturating_sub(self.thread_faults);
        split.majflt = now.process_majflt.saturating_sub(self.process_majflt);
        split.twig_pool_misses = now.twig_pool_misses.saturating_sub(self.twig_pool_misses);
        split.twig_pool_refills = now.twig_pool_refills.saturating_sub(self.twig_pool_refills);
        split.append_behind = now.append_behind.saturating_sub(self.append_behind);
        split.populate_lag_mb = (n42_twig_core::prefault::append_populate_stats().1 >> 20) as u64;
        split.seals = now.seals.saturating_sub(self.seals);
        split.seal_ms = now.seal_us.saturating_sub(self.seal_us) / 1000;
    }
}

/// `getrusage(who)`: (minor + major faults, major faults); zeros if it fails.
fn rusage(who: libc::c_int) -> (u64, u64) {
    // SAFETY: `getrusage` writes one `rusage` into the zeroed struct it is given.
    let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
    // SAFETY: as above; `who` is RUSAGE_SELF or RUSAGE_THREAD.
    if unsafe { libc::getrusage(who, &raw mut usage) } != 0 {
        return (0, 0);
    }
    let (minor, major) = (usage.ru_minflt.max(0) as u64, usage.ru_majflt.max(0) as u64);
    (minor + major, major)
}

/// The delta log's position, as the node last left it.
#[derive(Debug, Default, Clone, Copy)]
struct PersistCursor {
    /// The block the checkpoint plus the log currently stand at, so a
    /// block's own delta (captured when it was computed) can be used when
    /// it is that block's child.
    head: B256,
    /// The append cursor the checkpoint plus the log currently describe.
    next_slot: u64,
    /// Bytes of `forest.log` that belong to that description. A restart that
    /// stopped short of the end leaves this below the file's length, and the
    /// next append truncates the remainder rather than writing after it.
    log_len: u64,
    /// Size of the checkpoint the log is measured against.
    checkpoint_len: u64,
    /// A background compaction is folding `forest.log.sealed` into the
    /// checkpoint; no second one starts, and the log is not rotated again,
    /// until it has finished.
    compacting: bool,
    /// The segment the last compaction was started on, kept so a retry
    /// after a failure folds it to its own head.
    sealed: Option<SealedSegment>,
}

/// A sealed `forest.log.sealed` and when a fold of it was last started.
#[derive(Debug, Clone, Copy)]
struct SealedSegment {
    /// The block the segment ends at: the head it was rotated at.
    head: (u64, B256),
    /// When a compaction of it was last started.
    started_at: std::time::Instant,
}

/// How long a failed compaction waits before the next due block retries it:
/// each retry reads the whole checkpoint and replays the segment.
#[cfg(not(test))]
const COMPACTION_RETRY_PAUSE: std::time::Duration = std::time::Duration::from_secs(30);
#[cfg(test)]
const COMPACTION_RETRY_PAUSE: std::time::Duration = std::time::Duration::ZERO;

#[cfg(test)]
thread_local! {
    /// Run once between [`QmdbNodeState::persist_canonical`]'s two holds of
    /// the forest, on the persisting thread: a test's way to move the tree
    /// there.
    static BETWEEN_PERSIST_HOLDS: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
thread_local! {
    /// Makes the next removal of the live log after a rewrite fail on this
    /// thread, as an unlink refused by the file system would.
    static FAIL_LOG_REMOVAL: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Sets [`FAIL_LOG_REMOVAL`] for this thread.
#[cfg(test)]
fn fail_next_log_removal() {
    FAIL_LOG_REMOVAL.with(|fail| fail.set(true));
}

/// Removes the live delta log a rewritten checkpoint supersedes
/// ([`std::fs::remove_file`], or the failure a test asked for).
fn remove_live_log(path: &Path) -> std::io::Result<()> {
    #[cfg(test)]
    if FAIL_LOG_REMOVAL.with(|fail| fail.replace(false)) {
        return Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied));
    }
    std::fs::remove_file(path)
}

#[cfg(test)]
thread_local! {
    /// Makes the `n`th delta append from now fail on this thread (0: none),
    /// as a full disk would.
    static FAIL_DELTA_APPEND: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

/// Sets [`FAIL_DELTA_APPEND`] for this thread.
#[cfg(test)]
fn fail_delta_append(nth: u32) {
    FAIL_DELTA_APPEND.with(|fail| fail.set(nth));
}

#[cfg(test)]
thread_local! {
    /// [`checkpoint_sync`] on for this thread.
    static FORCE_CHECKPOINT_SYNC: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Sets [`FORCE_CHECKPOINT_SYNC`] for this thread.
#[cfg(test)]
fn force_checkpoint_sync() {
    FORCE_CHECKPOINT_SYNC.with(|on| on.set(true));
}

/// Sets [`BETWEEN_PERSIST_HOLDS`] for this thread.
#[cfg(test)]
fn set_between_persist_holds(hook: Box<dyn FnOnce()>) {
    BETWEEN_PERSIST_HOLDS.with(|slot| *slot.borrow_mut() = Some(hook));
}

/// A handle to the node's QMDB state. Cheap to clone; all clones share it.
#[derive(Clone)]
pub struct QmdbNodeState {
    inner: Arc<Inner>,
}

/// A run of blocks whose roots are filed before the run is known to be good.
/// Until [`Self::keep`], what it alone filed answers nobody else and carries
/// nobody else's block; dropped before that (a refusal, a panic), its records
/// and the fields it recorded ([`crate::executed_fields::in_run`]) are removed.
/// A block another caller files as well is that caller's and stays.
#[derive(Debug)]
pub struct FilingRun<'a> {
    state: &'a QmdbNodeState,
    id: u64,
    kept: std::sync::atomic::AtomicBool,
}

impl FilingRun<'_> {
    /// The run's name, unique in this process.
    pub const fn id(&self) -> u64 {
        self.id
    }

    /// [`QmdbNodeState::insert_block_operations`] for this run.
    pub fn insert_block_operations(
        &self,
        parent: B256,
        block_hash: B256,
        number: u64,
        ops: QmdbOps,
    ) -> Result<B256, NodeStateError> {
        self.state.insert_block_operations_for(parent, block_hash, number, ops, Some(self.id))
    }

    /// [`QmdbNodeState::validate_block_operations`] for this run.
    pub fn validate_block_operations(
        &self,
        parent: B256,
        block_hash: B256,
        number: u64,
        ops: QmdbOps,
        header_root: B256,
    ) -> Result<B256, NodeStateError> {
        self.state.validate_block_operations_for(parent, block_hash, number, ops, header_root, Some(self.id))
    }

    /// The run is good: its records and fields are held as any others from now
    /// on, and dropping it removes nothing.
    pub fn keep(&self) -> Result<(), NodeStateError> {
        self.state.with_forest("end_run", |forest| {
            forest.end_run(self.id);
            Ok(())
        })?;
        crate::executed_fields::keep_run(self.id);
        self.kept.store(true, std::sync::atomic::Ordering::Release);
        Ok(())
    }

    /// Whether [`Self::keep`] was called.
    pub fn is_kept(&self) -> bool {
        self.kept.load(std::sync::atomic::Ordering::Acquire)
    }

    /// Removes what is still this run's alone. See `QmdbForest::discard_run`.
    fn discard(&self) -> Result<usize, NodeStateError> {
        self.state.with_forest("discard", |forest| forest.discard_run(self.id))
    }
}

impl Drop for FilingRun<'_> {
    fn drop(&mut self) {
        if self.is_kept() {
            return;
        }
        // Records that cannot be removed stay marked as the run's: they are
        // nobody's answer, and a caller that computes the block compares.
        // Of a wrong root (deferred execution only) that caller then gets
        // `OtherRoot` until a restart. Not replaced here: the discard fails
        // where the tree cannot leave the run's block, from which nothing
        // else can be computed either. That is a poisoned forest, but also a
        // failure that poisons nothing: an undo refused before it began (a
        // twig that cannot be read back, a record that does not fit), or
        // no way back (`NotApplied`, `Unreachable`).
        if let Err(err) = self.discard() {
            error!(target: "n42.qmdb", %err, "the roots of a refused run could not be removed; nobody is answered from them");
        }
        crate::executed_fields::forget_run(self.id);
    }
}

/// Two handles are equal when they share the forest — the only comparison that
/// means anything for a handle, and what lets types holding one keep their
/// derived `PartialEq`.
impl PartialEq for QmdbNodeState {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.inner, &other.inner)
    }
}

impl Eq for QmdbNodeState {}

impl std::fmt::Debug for QmdbNodeState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let forest = self.lock_as("fmt");
        f.debug_struct("QmdbNodeState")
            .field("dir", &self.inner.dir)
            .field("initialised", &forest.is_some())
            .field("head", &forest.as_ref().map(QmdbForest::head))
            .finish()
    }
}

impl QmdbNodeState {
    /// A handle for `chain`, persisting under `dir`. Not yet usable — see
    /// [`Self::initialize`].
    ///
    /// On a profile-1 chain a directory that already holds a file-mode
    /// checkpoint (`forest.ckpt`) stays in file mode whatever the
    /// environment says (other chains keep `N42_QMDB_ENTRY_FILE`): the heap layout
    /// cannot read it, and a forest restored from a `0x03` snapshot with
    /// tombstones (`n42-init-snapshot init`) exists only in file mode.
    pub fn new(chain: Arc<ChainSpec>, dir: impl Into<PathBuf>) -> Self {
        let dir = dir.into();
        let file_mode = entry_file_enabled()
            || (reth_chainspec::qmdb::is_profile1(&chain.genesis) && dir.join(CKPT_FILE).exists());
        Self::new_with_entry_file(chain, dir, file_mode)
    }

    /// [`Self::new`] with the entry file on or off regardless of the
    /// environment (tests run both in one process).
    pub fn new_with_entry_file(chain: Arc<ChainSpec>, dir: impl Into<PathBuf>, entry_file: bool) -> Self {
        Self {
            inner: Arc::new(Inner {
                announced: std::sync::atomic::AtomicU64::new(0),
                kept_root: std::sync::OnceLock::new(),
                forest: Mutex::new(None),
                entry_compaction: Arc::new(crate::entry_compaction::EntryCompaction::new(
                    crate::entry_compaction::EntryCompactConfig::from_env(),
                )),
                frontier_write: Mutex::new(()),
                durable_head_reader: Mutex::new(None),
                forest_holder: Mutex::new(""),
                pending_renames: Mutex::new(Vec::new()),
                pending_rename_count: std::sync::atomic::AtomicUsize::new(0),
                rename_aliases: Mutex::new(Vec::new()),
                rename_alias_count: std::sync::atomic::AtomicUsize::new(0),
                failed_renames: std::sync::atomic::AtomicU64::new(0),
                root_splits: Mutex::new(std::collections::VecDeque::new()),
                chain,
                dir: dir.into(),
                persist: Mutex::new(PersistCursor::default()),
                compaction: Mutex::new(None),
                entry_file,
                read_view: std::sync::OnceLock::new(),
                read_view_wanted: std::sync::atomic::AtomicBool::new(read_view_env()),
                reader_keep_cap: std::sync::atomic::AtomicU64::new(reader_keep_cap_env()),
                canonical_number: std::sync::atomic::AtomicU64::new(0),
                lag_warned: std::sync::atomic::AtomicU64::new(0),
                lag_logged_at: std::sync::atomic::AtomicU64::new(0),
                compactions: std::sync::atomic::AtomicU64::new(0),
                compaction_bytes: std::sync::atomic::AtomicU64::new(0),
                compaction_ms: std::sync::atomic::AtomicU64::new(0),
                compaction_ms_total: std::sync::atomic::AtomicU64::new(0),
                compaction_phases: Mutex::new([0; 5]),
                tree_back: std::sync::Condvar::new(),
                #[cfg(test)]
                during_lease: Mutex::new(None),
                #[cfg(test)]
                after_look: Mutex::new(None),
                compute_offlock: std::sync::atomic::AtomicBool::new(compute_offlock_env()),
                refuse_stale_builds: std::sync::atomic::AtomicBool::new(false),
                committed_source: std::sync::RwLock::new(None),
                persist_batch: std::sync::atomic::AtomicBool::new(persist_batch_env()),
                canonical_defer: std::sync::atomic::AtomicBool::new(canonical_defer_env()),
                deferred_canonicals: Default::default(),
                logged: Default::default(),
                catch_up: std::sync::OnceLock::new(),
                leased_roots: Default::default(),
                renamed_parents: Default::default(),
                tree_waits: Default::default(),
                persist_fallbacks: Default::default(),
                persists: Default::default(),
                persist_wait_us: Default::default(),
                persist_hold_us: Default::default(),
                persist_advance_us: Default::default(),
                persist_holds: Default::default(),
                occupancy: Default::default(),
                unchecked_restart: std::sync::OnceLock::new(),
                import_settled: Default::default(),
                head_header_root: std::sync::OnceLock::new(),
                history_mode: Mutex::new(crate::history::HistoryMode::from_env()),
                #[cfg(feature = "test-hooks")]
                test_mislabel: Mutex::new(None),
                history: std::sync::OnceLock::new(),
                history_config: Mutex::new(None),
            }),
        }
    }

    /// Builds the read view at `head` from the forest standing there, and
    /// has the tree tell it before cutting the entry file. A failure leaves
    /// the node without the view (reads go to the database) and says so.
    fn build_read_view(&self, forest: &mut QmdbForest, head: (u64, B256)) {
        let started = std::time::Instant::now();
        let built = forest
            .flush_entries_for_sync()
            .map_err(|e| e.to_string())
            .and_then(|_| forest.live_entry_offsets().ok_or_else(|| "no entry file".to_owned()))
            .and_then(|live| {
                crate::read_view::QmdbReadView::build(&self.entry_file_path(), head, live).map_err(|e| e.to_string())
            });
        match built {
            Ok(view) => {
                forest.set_truncation_guard(Some(view.clone()));
                // The records of the blocks the database has yet to persist are
                // what the view advances by; keep them past the retention depth,
                // as far below the head as this node's cap reaches.
                let cap = self.reader_keep_cap();
                forest.set_reader_keep_cap(cap);
                forest.set_keep_from(Some(head.0 + 1));
                info!(
                    target: "n42.qmdb",
                    block = head.0, keys = view.len(), keep_cap = cap,
                    build_ms = started.elapsed().as_millis() as u64,
                    "built the QMDB read view",
                );
                let _ = self.inner.read_view.set(view);
            }
            Err(error) => warn!(target: "n42.qmdb", %error, "the QMDB read view was not built; state reads go to the database"),
        }
    }

    /// Whether `initialize` builds the read view (overrides `N42_QMDB_READS`).
    pub fn set_read_view_wanted(&self, on: bool) {
        self.inner.read_view_wanted.store(on, std::sync::atomic::Ordering::Relaxed);
    }

    /// How far below the canonical head the forest keeps records for the read
    /// view; see [`reader_keep_cap_env`] for what the choice costs.
    pub fn reader_keep_cap(&self) -> u64 {
        self.inner.reader_keep_cap.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Overrides [`reader_keep_cap_env`] for this node state; takes effect
    /// when the read view is built.
    pub fn set_reader_keep_cap(&self, cap: u64) {
        self.inner.reader_keep_cap.store(cap, std::sync::atomic::Ordering::Relaxed);
    }

    /// The read view, if one was built, borrowed.
    pub fn read_view_ref(&self) -> Option<&crate::read_view::QmdbReadView> {
        self.inner.read_view.get().map(AsRef::as_ref)
    }

    /// The read view, if one was built.
    pub fn read_view(&self) -> Option<Arc<crate::read_view::QmdbReadView>> {
        self.inner.read_view.get().cloned()
    }

    /// The database persisted `blocks` (ascending by number): the read view
    /// moves with them, and is invalidated if it cannot follow exactly. The
    /// forest keeps the records of the blocks after the view's head for it
    /// until then (`QmdbForest::set_keep_from`), and drops the keep once the
    /// view is invalid.
    pub fn on_persisted(&self, blocks: &[(u64, B256)]) {
        if let Some(last) = blocks.iter().map(|(number, _)| *number).max() {
            self.inner.entry_compaction.note_persisted(last, blocks.len() as u64);
            // The batch before this one is committed: the database's head is
            // not below it any more.
            let before = self.inner.announced.swap(last, std::sync::atomic::Ordering::AcqRel).min(last);
            // It may stand at that batch's last block until this one is
            // committed, and need the blocks below that one too.
            let before = before.saturating_sub(64);
            if self.inner.entry_file && let Err(error) = n42_qmdb_state::kept::forget_below(&self.entry_file_path(), before) {
                warn!(target: "n42.qmdb", %error, "could not drop kept QMDB entries");
            }
        }
        let Some(view) = self.inner.read_view.get() else { return };
        // Called ahead of the batch's commit: the database's readers stay at
        // the view's head until then, however far the view advances here.
        view.hold_journals_from(view.head().0);
        let mut split = PersistSplit::default();
        if self.persist_batch() {
            self.persist_batched(view, blocks, &mut split);
        } else {
            self.persist_each(view, blocks, &mut split);
        }
        self.note_persist(blocks.len(), split);
        self.note_reader_lag();
    }

    /// [`Self::on_persisted`] one block per hold of the forest's lock.
    fn persist_each(&self, view: &crate::read_view::QmdbReadView, blocks: &[(u64, B256)], split: &mut PersistSplit) {
        use crate::read_view::Position;
        for &(number, hash) in blocks {
            match view.position(number, hash) {
                Position::Held => {}
                Position::Invalid => return self.release_reader_records(),
                Position::Mismatch => {
                    view.invalidate("a persisted block is not the block the view holds");
                    return self.release_reader_records();
                }
                Position::Gap => {
                    view.invalidate("the database persisted past the view's next block");
                    return self.release_reader_records();
                }
                Position::Next => {
                    if !self.list_and_advance(view, &[(number, hash)], split) {
                        return;
                    }
                }
            }
        }
    }

    /// [`Self::on_persisted`] with the whole batch under one hold
    /// (`N42_QMDB_PERSIST_BATCH`): the blocks the view advances through are
    /// picked out first, exactly as the per-block walk would meet them; their
    /// changes are listed and the view's floor raised for each under one
    /// hold; the view then advances through them in order outside it; and
    /// whatever stopped the walk is applied last, as it would have been after
    /// those advances.
    fn persist_batched(&self, view: &crate::read_view::QmdbReadView, blocks: &[(u64, B256)], split: &mut PersistSplit) {
        use crate::read_view::Position;
        let mut todo: Vec<(u64, B256)> = Vec::new();
        let mut stop = None;
        let mut next = view.head().0 + 1;
        for &(number, hash) in blocks {
            if let Some(first) = todo.first().map(|block| block.0).filter(|first| (*first..next).contains(&number)) {
                if todo[(number - first) as usize].1 != hash {
                    stop = Some(PersistStop::Invalidate("a persisted block is not the block the view holds"));
                    break;
                }
                continue;
            }
            if number == next {
                if !view.is_valid() {
                    stop = Some(PersistStop::Invalid);
                    break;
                }
                todo.push((number, hash));
                next += 1;
                continue;
            }
            if number > next {
                stop = Some(PersistStop::Invalidate("the database persisted past the view's next block"));
                break;
            }
            match view.position(number, hash) {
                Position::Held => {}
                Position::Invalid => {
                    stop = Some(PersistStop::Invalid);
                    break;
                }
                Position::Mismatch => {
                    stop = Some(PersistStop::Invalidate("a persisted block is not the block the view holds"));
                    break;
                }
                Position::Next | Position::Gap => {
                    stop = Some(PersistStop::Invalidate("the database persisted past the view's next block"));
                    break;
                }
            }
        }
        if !todo.is_empty() && !self.list_and_advance(view, &todo, split) {
            return;
        }
        match stop {
            None => {}
            Some(PersistStop::Invalid) => self.release_reader_records(),
            Some(PersistStop::Invalidate(why)) => {
                view.invalidate(why);
                self.release_reader_records();
            }
        }
    }

    /// Lists `todo`'s changes (consecutive blocks, the first the view's next)
    /// under one hold of the forest's lock -- raising the view's floor past
    /// each block's records under that same hold, before any later holder
    /// could cut them -- and advances the view through them outside it.
    /// `false` when the view was invalidated on the way.
    fn list_and_advance(
        &self,
        view: &crate::read_view::QmdbReadView,
        todo: &[(u64, B256)],
        split: &mut PersistSplit,
    ) -> bool {
        let (listed, failure) = self.list_persisted(view, todo, split);
        let advancing = std::time::Instant::now();
        for (number, hash, changes, raised) in listed {
            view.advance(number, hash, &changes, raised);
        }
        split.advance_us += advancing.elapsed().as_micros() as u64;
        match failure {
            None => true,
            Some(why) => {
                view.invalidate(why);
                self.release_reader_records();
                false
            }
        }
    }

    /// `todo`'s changes with the floors they raised, and why the listing
    /// stopped short, if it did. With `N42_QMDB_COMPUTE_OFFLOCK` the hold
    /// first tries the blocks' shared parts, which need no tree (so it does
    /// not wait for a leased one) and copy nothing under the lock; a block
    /// without them sends the whole list to the tree, as without the switch.
    fn list_persisted(
        &self,
        view: &crate::read_view::QmdbReadView,
        todo: &[(u64, B256)],
        split: &mut PersistSplit,
    ) -> (Vec<Listed>, Option<&'static str>) {
        let Some(&(last, _)) = todo.last() else { return (Vec::new(), None) };
        if self.compute_offlock() {
            let parts = self.with_forest_timed("on_persisted_parts", split, |forest| {
                let mut parts = Vec::with_capacity(todo.len());
                for (_, hash) in todo {
                    let Some(block) = forest.block_changes_parts(hash) else { return Ok(None) };
                    parts.push(block);
                }
                let raised: Vec<_> = parts.iter().map(|block| view.raise_floor_to(block.max_offset())).collect();
                forest.set_keep_from(Some(last + 1));
                Ok(Some((parts, raised)))
            });
            match parts {
                Ok(Some((parts, raised))) => {
                    let listing = std::time::Instant::now();
                    let listed = todo
                        .iter()
                        .zip(parts)
                        .zip(raised)
                        .map(|((&(number, hash), block), raised)| (number, hash, block.changes(), raised))
                        .collect();
                    split.advance_us += listing.elapsed().as_micros() as u64;
                    return (listed, None);
                }
                Ok(None) => {
                    self.inner.persist_fallbacks.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
                Err(_) => return (Vec::new(), Some("the forest could not list a persisted block's changes")),
            }
        }
        let listed = self.with_forest_timed("on_persisted", split, |forest| {
            // A block computed on an older parent (a stale build) may have
            // moved the tree off the persisted blocks' path; stand it back on
            // them before listing, or the view is invalidated for good.
            let hashes: Vec<B256> = todo.iter().map(|&(_, hash)| hash).collect();
            if let Some(&last_hash) = hashes.last()
                && forest.restore_path_to(&hashes, last_hash)?
            {
                info!(target: "n42.qmdb", block = last, "stood the QMDB tree back on the persisted blocks' path");
            }
            forest.flush_entries_for_sync()?;
            let mut listed = Vec::with_capacity(todo.len());
            for &(number, hash) in todo {
                let Some(changes) = forest.block_changes(&hash) else {
                    return Ok((listed, Some("a persisted block's changes are not on the tree's path")));
                };
                let raised = view.raise_floor(&changes);
                forest.set_keep_from(Some(number + 1));
                listed.push((number, hash, changes, raised));
            }
            Ok((listed, None))
        });
        listed.unwrap_or_else(|_| (Vec::new(), Some("the forest could not list a persisted block's changes")))
    }

    /// [`Self::with_forest`], adding the wait for the lock and the hold to
    /// `split`.
    fn with_forest_timed<T>(
        &self,
        label: &'static str,
        split: &mut PersistSplit,
        f: impl FnOnce(&mut QmdbForest) -> Result<T, StateError>,
    ) -> Result<T, NodeStateError> {
        let asked = std::time::Instant::now();
        let mut guard = self.lock_as(label);
        let acquired = std::time::Instant::now();
        let out = match guard.as_mut() {
            Some(forest) => f(forest).map_err(NodeStateError::from),
            None => Err(NodeStateError::Uninitialised),
        };
        drop(guard);
        split.lock_wait_us += acquired.saturating_duration_since(asked).as_micros() as u64;
        split.lock_hold_us += acquired.elapsed().as_micros() as u64;
        split.holds += 1;
        out
    }

    /// Logs one persistence call's split (DEBUG) and adds it to the running
    /// sums, logged at INFO every [`PERSIST_SPLIT_LOG_EVERY`] calls.
    fn note_persist(&self, blocks: usize, split: PersistSplit) {
        use std::sync::atomic::Ordering::Relaxed;
        let ms = |us: u64| us as f64 / 1000.0;
        debug!(
            target: "n42.qmdb",
            blocks,
            holds = split.holds,
            qmdb_lock_wait_ms = ms(split.lock_wait_us),
            qmdb_lock_hold_ms = ms(split.lock_hold_us),
            qmdb_advance_ms = ms(split.advance_us),
            "QMDB persist split",
        );
        let inner = &self.inner;
        let persists = inner.persists.fetch_add(1, Relaxed) + 1;
        let wait = inner.persist_wait_us.fetch_add(split.lock_wait_us, Relaxed) + split.lock_wait_us;
        let hold = inner.persist_hold_us.fetch_add(split.lock_hold_us, Relaxed) + split.lock_hold_us;
        let advance = inner.persist_advance_us.fetch_add(split.advance_us, Relaxed) + split.advance_us;
        let holds = inner.persist_holds.fetch_add(split.holds, Relaxed) + split.holds;
        if persists.is_multiple_of(PERSIST_SPLIT_LOG_EVERY) {
            info!(
                target: "n42.qmdb",
                persists,
                holds,
                qmdb_lock_wait_ms = ms(wait),
                qmdb_lock_hold_ms = ms(hold),
                qmdb_advance_ms = ms(advance),
                fallbacks = inner.persist_fallbacks.load(Relaxed),
                batch = self.persist_batch(),
                offlock = self.compute_offlock(),
                "QMDB persist split (running sums)",
            );
        }
    }

    /// Whether roots are computed on a leased tree (`N42_QMDB_COMPUTE_OFFLOCK`).
    pub fn compute_offlock(&self) -> bool {
        self.inner.compute_offlock.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Refuses builds on an ancestor of the canonical head
    /// (`QmdbForest::check_build_parent`). Only for a chain with finality,
    /// where the canonical head follows the committed block and a parent
    /// below it is a stale request (the HotStuff-2 node sets it); on a chain
    /// without finality (`APoS`, the deferred-execution fork tests) a build on
    /// an older block is a legitimate fork. Off by default.
    pub fn set_refuse_stale_builds(&self, on: bool) {
        self.inner.refuse_stale_builds.store(on, std::sync::atomic::Ordering::Relaxed);
    }

    /// Whether builds on an ancestor of the canonical head are refused.
    pub fn refuse_stale_builds(&self) -> bool {
        self.inner.refuse_stale_builds.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Where the build guard learns the committed block's number
    /// ([`QmdbForest::check_build_parent_above`]): a parent at or above it is
    /// not refused although the canonical head is past it. Without a source,
    /// or when it answers `None`, the guard refuses every ancestor of the
    /// head, as before.
    pub fn set_committed_source(&self, source: Option<CommittedSource>) {
        if let Ok(mut slot) = self.inner.committed_source.write() {
            *slot = source;
        }
    }

    /// The committed block's number, when a source knows it.
    pub fn committed_number(&self) -> Option<u64> {
        self.inner.committed_source.read().ok()?.as_ref()?()
    }

    /// The build guard: [`QmdbForest::check_build_parent_above`] with the
    /// committed block when [`Self::refuse_stale_builds`] is on.
    fn check_build_parent(&self, forest: &QmdbForest, parent: &B256) -> Result<(), StateError> {
        if self.refuse_stale_builds() { forest.check_build_parent_above(parent, self.committed_number()) } else { Ok(()) }
    }

    /// Overrides `N42_QMDB_COMPUTE_OFFLOCK` for this state.
    pub fn set_compute_offlock(&self, on: bool) {
        self.inner.compute_offlock.store(on, std::sync::atomic::Ordering::Relaxed);
    }

    /// Whether a persistence batch is listed under one hold (`N42_QMDB_PERSIST_BATCH`).
    pub fn persist_batch(&self) -> bool {
        self.inner.persist_batch.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Overrides `N42_QMDB_PERSIST_BATCH` for this state.
    pub fn set_persist_batch(&self, on: bool) {
        self.inner.persist_batch.store(on, std::sync::atomic::Ordering::Relaxed);
    }

    /// Whether a canonical head arriving during a lease is recorded without
    /// waiting for the tree (`N42_QMDB_CANONICAL_DEFER`).
    pub fn canonical_defer(&self) -> bool {
        self.inner.canonical_defer.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Overrides `N42_QMDB_CANONICAL_DEFER` for this state.
    pub fn set_canonical_defer(&self, on: bool) {
        self.inner.canonical_defer.store(on, std::sync::atomic::Ordering::Relaxed);
    }

    /// The forest's occupancy by label since its last periodic line
    /// ([`crate::occupancy`]): `tree_lease` is the leased tree's time out.
    pub fn occupancy(&self) -> Vec<(&'static str, crate::occupancy::LabelSums)> {
        self.inner.occupancy.snapshot()
    }

    /// What the off-lock root and the persistence holds have done so far.
    pub fn offlock_counters(&self) -> OfflockCounters {
        use std::sync::atomic::Ordering::Relaxed;
        let inner = &self.inner;
        OfflockCounters {
            leased_roots: inner.leased_roots.load(Relaxed),
            renamed_parents: inner.renamed_parents.load(Relaxed),
            tree_waits: inner.tree_waits.load(Relaxed),
            persist_fallbacks: inner.persist_fallbacks.load(Relaxed),
            persists: inner.persists.load(Relaxed),
            persist_split: PersistSplit {
                lock_wait_us: inner.persist_wait_us.load(Relaxed),
                lock_hold_us: inner.persist_hold_us.load(Relaxed),
                advance_us: inner.persist_advance_us.load(Relaxed),
                holds: inner.persist_holds.load(Relaxed),
            },
            deferred_canonicals: inner.deferred_canonicals.load(Relaxed),
            failed_renames: inner.failed_renames.load(Relaxed),
        }
    }

    /// The database unwound the state above `number`: the read view steps
    /// back through its journals to it, and the forest keeps the records of
    /// the blocks after it for the view's next advances.
    pub fn on_unwound(&self, number: u64) {
        if let Some(history) = self.inner.history.get() {
            history.truncate_above(number);
        }
        let Some(view) = self.inner.read_view.get() else { return };
        if view.head().0 <= number {
            return;
        }
        if view.revert_to(number) {
            let _ = self.with_forest("on_unwound", |forest| {
                forest.set_keep_from(Some(number + 1));
                Ok(())
            });
        } else {
            self.release_reader_records();
        }
    }

    /// The database is unwinding the state above `number` in a transaction
    /// that has not committed ([`Self::on_unwound`] follows if it does): the
    /// forest keeps the records of the blocks after the lower of `number` and
    /// the view's head from now on. The view's next advances are the new
    /// branch's blocks after `number`, and until this the keep still stood
    /// past the old head, so only the retention depth held them: a commit
    /// that waits for readers while the canonical head moves on could lose
    /// them, and the view would be invalidated at the next persistence. The
    /// keep is also lowered when the tree's revert already stepped the view
    /// back (then [`Self::on_unwound`] finds nothing to do). Harmless if the
    /// transaction rolls back: the next persistence batch moves the keep to
    /// its own blocks.
    pub fn on_unwinding(&self, number: u64) {
        let Some(view) = self.inner.read_view.get() else { return };
        if !view.is_valid() {
            return;
        }
        let keep = view.head().0.min(number) + 1;
        let _ = self.with_forest("on_unwinding", |forest| {
            forest.set_keep_from(Some(keep));
            Ok(())
        });
    }

    /// The reader's lag -- the canonical head minus the read view's head, which
    /// is the block the database has persisted -- said out loud before it is
    /// fatal.
    ///
    /// The lag is what the keep cap bounds: at the cap the forest prunes the
    /// record of the view's next block, and the view is invalidated the moment
    /// the database persists it (loop183 V2a, where nothing was logged until
    /// blocks were being refused). So a WARN at half the cap in force and
    /// again at three quarters, once per crossing -- a node whose persistence
    /// has stalled stays over the threshold for every block it mines, and one
    /// line a block is a flood -- re-armed when the lag falls back under it.
    /// Both readings are cheap: the canonical number is kept beside the forest
    /// rather than in it, and the view's head is its own lock.
    fn note_reader_lag(&self) {
        let Some(view) = self.inner.read_view.get() else { return };
        if !view.is_valid() {
            return;
        }
        use std::sync::atomic::Ordering::Relaxed;
        let canonical = self.inner.canonical_number.load(Relaxed);
        let view_head = view.head().0;
        let reader_lag = canonical.saturating_sub(view_head);
        let cap = self.reader_keep_cap();
        let reached = match reader_lag {
            lag if lag >= cap / 4 * 3 => cap / 4 * 3,
            lag if lag >= cap / 2 => cap / 2,
            _ => 0,
        };
        if reached != self.inner.lag_warned.swap(reached, Relaxed) && reached > 0 {
            warn!(
                target: "n42.qmdb",
                reader_lag, view_head, canonical, keep_cap = cap,
                "the QMDB read view is falling behind the chain; at the cap its records are pruned and it is invalidated",
            );
        }
        let logged_at = self.inner.lag_logged_at.load(Relaxed);
        if canonical.saturating_sub(logged_at) >= READER_LAG_LOG_EVERY
            && self.inner.lag_logged_at.compare_exchange(logged_at, canonical, Relaxed, Relaxed).is_ok()
        {
            info!(target: "n42.qmdb", reader_lag, view_head, canonical, keep_cap = cap, "the QMDB read view's lag");
        }
    }

    /// An invalid view needs no records kept: the forest goes back to its
    /// retention depth.
    fn release_reader_records(&self) {
        let _ = self.with_forest("release_reader_records", |forest| {
            forest.set_keep_from(None);
            Ok(())
        });
    }

    /// TEST ONLY: arms the mislabel injector
    /// ([`n42_qmdb_state::test_mislabel`]) for `block`, with its marker in
    /// this state's directory. `bin/n42` calls it only after
    /// [`n42_qmdb_state::test_mislabel::configure`] accepted the flag, the
    /// variable and the chain. Takes effect on the forest held now and on
    /// every one installed later.
    #[cfg(feature = "test-hooks")]
    pub fn arm_test_mislabel(&self, block: u64) {
        let injector = n42_qmdb_state::test_mislabel::TestMislabel::new(
            block,
            Some(self.inner.dir.join(n42_qmdb_state::test_mislabel::MARKER_FILE)),
        );
        *self.inner.test_mislabel.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(injector.clone());
        let mut guard = self.inner.forest.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(forest) = guard.as_mut() {
            forest.arm_test_mislabel(injector);
        }
    }

    /// `forest` checking every block before it is persisted on a profile-1
    /// chain (AM41), only small ones elsewhere.
    fn with_persist_check(&self, mut forest: QmdbForest) -> QmdbForest {
        forest.check_every_persist(reth_chainspec::qmdb::is_profile1(&self.inner.chain.genesis));
        forest
    }

    /// `forest` with the mislabel injector armed, if this state has one.
    #[cfg(feature = "test-hooks")]
    fn with_test_mislabel(&self, mut forest: QmdbForest) -> QmdbForest {
        if let Some(injector) = self.inner.test_mislabel.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone() {
            forest.arm_test_mislabel(injector);
        }
        forest
    }

    /// `forest` as it is: no injector in this build.
    #[cfg(not(feature = "test-hooks"))]
    #[allow(clippy::unused_self, clippy::missing_const_for_fn)]
    fn with_test_mislabel(&self, forest: QmdbForest) -> QmdbForest {
        forest
    }

    /// Overrides `N42_QMDB_HISTORY` for this node state; takes effect at
    /// initialisation.
    pub fn set_history_mode(&self, mode: crate::history::HistoryMode) {
        *self.inner.history_mode.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Ok(mode);
    }

    /// Overrides history's tuning (segment length, request budget) for this
    /// node state; takes effect at initialisation. The mode stays the one
    /// [`Self::set_history_mode`] or the environment sets.
    pub fn set_history_config(&self, config: crate::history::HistoryConfig) {
        *self.inner.history_config.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(config);
    }

    /// The history mode, refused when it cannot be honoured: an unparsable
    /// value, heap-mode entries (history reads past records from
    /// `entries.log`), or the entry compaction (it punches the dead records
    /// a past height's proofs read).
    fn checked_history_mode(&self) -> Result<crate::history::HistoryMode, NodeStateError> {
        let mode = self
            .inner
            .history_mode
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
            .map_err(NodeStateError::History)?;
        if !mode.is_on() {
            return Ok(mode);
        }
        if !self.inner.entry_file {
            return Err(NodeStateError::History(format!(
                "{}={mode:?} needs the entry file (N42_QMDB_ENTRY_FILE=1): past states are read from entries.log",
                crate::history::HISTORY_ENV
            )));
        }
        if self.inner.entry_compaction.config().enabled {
            return Err(NodeStateError::History(format!(
                "{}={mode:?} cannot run with N42_QMDB_COMPACT=1: compaction punches the dead records past heights are proved from",
                crate::history::HISTORY_ENV
            )));
        }
        Ok(mode)
    }

    /// The QMDB history, when the node keeps one.
    pub fn history(&self) -> Option<Arc<crate::history::QmdbHistory>> {
        self.inner.history.get().cloned()
    }

    /// Proves raw QMDB `keys` as the state stood after block `target`, against
    /// `expected_root` (the root the header that commits that state carries).
    /// See [`crate::history`].
    pub fn prove_historical(
        &self,
        target: (u64, B256),
        expected_root: B256,
        keys: &[[u8; 32]],
    ) -> Result<crate::history::HistoricalProof, crate::history::HistoryError> {
        let history = self.inner.history.get().ok_or(crate::history::HistoryError::Disabled)?;
        history.prove(target, expected_root, keys, self)
    }

    /// Whether the entries live in the file.
    pub fn uses_entry_file(&self) -> bool {
        self.inner.entry_file
    }

    /// Where the file-mode checkpoint lives.
    pub fn ckpt_path(&self) -> PathBuf {
        self.inner.dir.join(CKPT_FILE)
    }

    /// Where the entry file lives.
    pub fn entry_file_path(&self) -> PathBuf {
        self.inner.dir.join(ENTRY_FILE)
    }

    /// Where the snapshot lives.
    pub fn snapshot_path(&self) -> PathBuf {
        self.inner.dir.join(SNAPSHOT_FILE)
    }

    /// Where the delta log lives.
    pub fn delta_log_path(&self) -> PathBuf {
        self.inner.dir.join(DELTA_LOG_FILE)
    }

    /// Where the log segment under compaction lives, while one is.
    pub fn sealed_log_path(&self) -> PathBuf {
        self.inner.dir.join(SEALED_LOG_FILE)
    }

    /// Why the forest is poisoned, if it is ([`NodeStateError::Poisoned`]):
    /// for a health check or an `n42_qmdb_forest_poisoned` gauge where the
    /// node keeps its metrics (this crate has no registry). Also reports a
    /// poisoned forest lock.
    pub fn poisoned(&self) -> Option<String> {
        let guard = match self.inner.forest.try_lock() {
            Ok(guard) => guard,
            Err(std::sync::TryLockError::Poisoned(poisoned)) => poisoned_forest_guard(poisoned, "poisoned"),
            // Held: the holder is working, and a poisoning is logged anyway.
            Err(std::sync::TryLockError::WouldBlock) => return None,
        };
        guard.as_ref().and_then(|forest| forest.poisoned().map(str::to_owned))
    }

    /// The entry store's size ([`n42_twig_core::entry_store::EntryStoreStats`],
    /// `docs/QMDB_COMPACTION_DESIGN.md` 3.7), for the node's gauges. Never
    /// waits: `None` while the forest lock is held or before the forest is
    /// initialised, so a sampler skips that tick.
    pub fn entry_stats(&self) -> Option<n42_twig_core::entry_store::EntryStoreStats> {
        let guard = match self.inner.forest.try_lock() {
            Ok(guard) => guard,
            Err(std::sync::TryLockError::Poisoned(poisoned)) => poisoned_forest_guard(poisoned, "entry_stats"),
            Err(std::sync::TryLockError::WouldBlock) => return None,
        };
        guard.as_ref().map(QmdbForest::entry_stats)
    }

    /// Why this run restarted on a tree that was not checked against the
    /// root recorded for its head, if it did: no `forest.roots` (a datadir
    /// from before the check), no whole record of that head (a crash before
    /// it was recorded, or a ring slot overwritten by a later head), or an
    /// unreadable file. Set once at initialisation and kept for the run, for a
    /// health check beside [`Self::poisoned`]. The heads persisted from then
    /// on are recorded, so the next restart past one of them is checked.
    pub fn unchecked_restart(&self) -> Option<&str> {
        self.inner.unchecked_restart.get().map(String::as_str)
    }

    /// Gives the restart the state root `head`'s header carries, for a chain
    /// whose headers carry their own root (not under deferred execution,
    /// where a header carries its parent's). Called before
    /// [`Self::initialize`]: a restart with no record of that very head in
    /// `forest.roots` -- the file is not fsynced, so a power cut loses its
    /// last records -- checks the rebuilt tree against this instead of
    /// starting unchecked. The first call wins.
    pub fn expect_head_root(&self, head: (u64, B256), state_root: B256) {
        let _ = self.inner.head_header_root.set((head, state_root));
    }

    /// Where the persisted heads' roots are recorded ([`HeadRoots`]).
    pub fn head_roots_path(&self) -> PathBuf {
        self.inner.dir.join(HEAD_ROOTS_FILE)
    }

    /// Records the roots of heads just persisted. A failure is logged: the
    /// record only lets a restart check its tree.
    fn record_head_roots(&self, heads: &[(u64, B256, Option<B256>)]) {
        // A head whose root is not known is not recorded: a zero there would
        // make the next restart refuse to start rather than skip the check.
        let heads: Vec<(u64, B256, B256)> = heads
            .iter()
            .filter_map(|(number, hash, root)| root.filter(|root| !root.is_zero()).map(|root| (*number, *hash, root)))
            .collect();
        if let Err(error) = HeadRoots::write(&self.head_roots_path(), &heads) {
            warn!(target: "n42.qmdb", %error, "could not record the persisted QMDB heads' roots; a restart cannot check its tree");
        }
    }

    /// Records an imported head's root, durable before the checkpoint a
    /// start would load. A failure fails the import.
    fn record_import(&self, head: (u64, B256), root: B256) -> Result<(), NodeStateError> {
        let roots = self.head_roots_path();
        std::fs::create_dir_all(&self.inner.dir)
            .and_then(|()| HeadRoots::write(&roots, &[(head.0, head.1, root)]))
            .and_then(|()| HeadRoots::sync(&roots))
            .and_then(|()| crate::import_sign::sync_dir(&self.inner.dir))
            .map_err(|source| NodeStateError::Io { path: roots, source })
    }

    /// Drops an import's sign once `head`, a later block, has its own
    /// record: from then on a restart is one like any other.
    fn settle_import(&self, head: (u64, B256)) {
        use crate::import_sign::{read, ImportSign, SIGN_FILE};
        use std::sync::atomic::Ordering::Relaxed;
        if self.inner.import_settled.load(Relaxed) {
            return;
        }
        if let Ok(Some(ImportSign::Imported(number, _))) = read(&self.inner.dir) {
            if head.0 <= number || !matches!(HeadRoots::read(&self.head_roots_path(), head.0, head.1), Ok(Some(_))) {
                return;
            }
            remove_file_logged(self.inner.dir.join(SIGN_FILE));
        }
        self.inner.import_settled.store(true, Relaxed);
    }

    /// Loads what an import wrote back from disk, as a start does, and
    /// compares it with what was imported: head, root and append position,
    /// and the root record the first start checks against. The forest in
    /// memory is dropped first; this state is of no further use after it.
    pub fn check_import(&self, head: (u64, B256), root: B256, next_slot: u64) -> Result<(), NodeStateError> {
        *self.lock_as("check_import") = None;
        let refuse = |reason: String| NodeStateError::ImportReload { number: head.0, hash: head.1, reason };
        let missing = || refuse("no checkpoint".to_owned());
        let (at, loaded, position) = if self.inner.entry_file {
            let ckpt = read_ckpt(&self.ckpt_path())?.ok_or_else(missing)?;
            let (tree, _) = n42_twig_core::qmdb_compat::QmdbCompatTree::from_entry_file_readonly(
                &self.entry_file_path(),
                ckpt.next_slot,
                &ckpt.active,
            )
            .map_err(|error| refuse(error.to_string()))?;
            ((ckpt.head_number, ckpt.head_hash), B256::from(tree.root()), tree.next_slot())
        } else {
            let snapshot = read_snapshot(&self.snapshot_path())?.ok_or_else(missing)?;
            let root = QmdbForest::from_snapshot(&snapshot)?.root();
            ((snapshot.head_number, snapshot.head_hash), root, snapshot.tree.next_slot)
        };
        if at != head {
            return Err(refuse(format!("the checkpoint is at block {} ({})", at.0, at.1)));
        }
        if position != next_slot {
            return Err(refuse(format!("the append position is {position}, not {next_slot}")));
        }
        if loaded != root {
            return Err(refuse(format!("the root is {loaded}, not {root}")));
        }
        let roots = self.head_roots_path();
        match HeadRoots::read(&roots, head.0, head.1) {
            Ok(Some(recorded)) if recorded == root => Ok(()),
            Ok(recorded) => Err(refuse(format!("{HEAD_ROOTS_FILE} has {recorded:?} for its root, not {root}"))),
            Err(source) => Err(NodeStateError::Io { path: roots, source }),
        }
    }

    /// Compares the root of the tree a restart rebuilt at `head` with the
    /// one recorded when that head was persisted: a mismatch fails the
    /// initialisation, no record skips the check with a warning, except at
    /// the first start after an import, which is refused.
    fn check_restored_root(&self, head: (u64, B256), restored: B256) -> Result<(), NodeStateError> {
        let path = self.head_roots_path();
        // The record is a check, not state: a file that cannot be read skips
        // the comparison, as a missing record does.
        let other = self.root_told_elsewhere(head);
        let recorded = match HeadRoots::read(&path, head.0, head.1) {
            Ok(Some(recorded)) => Some(recorded),
            // No record of this head, but its header or its kept entries
            // carry its root.
            Ok(None) | Err(_) if other.is_some() => other,
            Ok(None) if !path.exists() => {
                self.note_unchecked_restart(head, "no forest.roots file (a datadir from before the root check)")?;
                None
            }
            Ok(None) => {
                self.note_unchecked_restart(
                    head,
                    "no whole record of this head in forest.roots (lost in a crash, or its slot overwritten)",
                )?;
                None
            }
            Err(error) => {
                self.note_unchecked_restart(head, &format!("forest.roots could not be read: {error}"))?;
                None
            }
        };
        match recorded {
            Some(recorded) if recorded == restored => {
                debug!(target: "n42.qmdb", block = head.0, %restored, "the restored QMDB root matches the recorded one");
                Ok(())
            }
            Some(recorded) => {
                tracing::error!(target: "n42.qmdb", block = head.0, hash = %head.1, %recorded, %restored, "the restored QMDB tree has the wrong root");
                Err(NodeStateError::RestoredRootMismatch { number: head.0, hash: head.1, recorded, restored })
            }
            None => Ok(()),
        }
    }

    /// The root of `head` from its header or from its kept entries.
    fn root_told_elsewhere(&self, head: (u64, B256)) -> Option<B256> {
        [&self.inner.kept_root, &self.inner.head_header_root]
            .into_iter()
            .find_map(|told| told.get().filter(|(at, _)| *at == head).map(|(_, root)| *root))
    }

    /// Refuses a start at `head` when nothing tells its root and the logs
    /// hold a block of another branch in its place or below: that block's
    /// entries may stand in the entry file where the head's stood. Reads
    /// only.
    fn refuse_unchecked_branch(&self, head: (u64, B256), checkpoint: (u64, B256)) -> Result<(), NodeStateError> {
        let recorded = HeadRoots::read(&self.head_roots_path(), head.0, head.1);
        if matches!(recorded, Ok(Some(_))) || self.root_told_elsewhere(head).is_some() {
            return Ok(());
        }
        let archive = self.inner.dir.join("recovery-archive");
        let mut logs: Vec<PathBuf> = match std::fs::read_dir(&archive) {
            Ok(entries) => entries
                .filter_map(|entry| Some(entry.ok()?.path()))
                .filter(|path| {
                    path.file_name().is_some_and(|name| {
                        let name = name.to_string_lossy();
                        !name.starts_with('.') && !name.starts_with("rollback-")
                    })
                })
                .map(|path| path.join("forest.log"))
                .collect(),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(source) => return Err(NodeStateError::Io { path: archive, source }),
        };
        logs.sort();
        logs.extend([self.sealed_log_path(), self.delta_log_path()]);
        let mut blocks = Vec::new();
        for log in logs {
            blocks.extend(log_blocks(&log).map_err(|source| NodeStateError::Io { path: log, source })?);
        }
        blocks.push(checkpoint);
        let after = blocks.iter().rposition(|block| *block == head).map_or(blocks.len(), |at| at + 1);
        let beside = |(number, hash): &(u64, B256)| *number == head.0 && *hash != head.1;
        let below = blocks[after..blocks.len().max(after + 1) - 1].iter().any(|(number, _)| *number <= head.0);
        if below || blocks.iter().any(beside) {
            return Err(NodeStateError::UncheckedBranch {
                number: head.0,
                hash: head.1,
                reason: match recorded {
                    Err(error) => format!("{HEAD_ROOTS_FILE} could not be read: {error}"),
                    _ => format!("{HEAD_ROOTS_FILE} holds no root of it"),
                },
            });
        }
        Ok(())
    }

    /// Marks this run as restarted unchecked ([`Self::unchecked_restart`])
    /// and says why; an error at the first start after an import.
    fn note_unchecked_restart(&self, head: (u64, B256), reason: &str) -> Result<(), NodeStateError> {
        if matches!(
            crate::import_sign::read(&self.inner.dir),
            Ok(Some(crate::import_sign::ImportSign::Imported(number, hash))) if (number, hash) == head
        ) {
            return Err(NodeStateError::ImportUnchecked { number: head.0, hash: head.1, reason: reason.to_owned() });
        }
        warn!(
            target: "n42.qmdb",
            block = head.0, hash = %head.1, path = %self.head_roots_path().display(), reason,
            "the restored QMDB tree is not checked against a recorded root; the heads persisted from now on are recorded",
        );
        let _ = self.inner.unchecked_restart.set(reason.to_owned());
        Ok(())
    }

    fn cursor(&self) -> MutexGuard<'_, PersistCursor> {
        self.inner
            .persist
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Takes the forest's lock for `label` (the caller, as the WARN lines
    /// name it): a wait over [`FOREST_LOCK_WARN_MS`] is logged with the label
    /// that held it, and so is a hold, when the guard is dropped.
    fn lock_as(&self, label: &'static str) -> ForestGuard<'_> {
        let asked = std::time::Instant::now();
        let (guard, held_by) = match self.inner.forest.try_lock() {
            Ok(guard) => (guard, ""),
            Err(std::sync::TryLockError::Poisoned(poisoned)) => (poisoned_forest_guard(poisoned, label), ""),
            Err(std::sync::TryLockError::WouldBlock) => {
                let held_by = *self.inner.forest_holder.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                (self.inner.forest.lock().unwrap_or_else(|poisoned| poisoned_forest_guard(poisoned, label)), held_by)
            }
        };
        let (guard, held_by) = self.wait_for_tree(guard, label, held_by);
        self.guard_for(guard, label, asked, held_by)
    }

    /// A taker whose label reads the tree waits, with the lock released, until
    /// a leased tree is back ([`TREE_FREE_LABELS`]); the wait is named
    /// `tree_lease` in the WARN line.
    fn wait_for_tree<'a>(
        &'a self,
        guard: MutexGuard<'a, Option<QmdbForest>>,
        label: &'static str,
        held_by: &'static str,
    ) -> (MutexGuard<'a, Option<QmdbForest>>, &'static str) {
        let leased = |forest: &mut Option<QmdbForest>| forest.as_ref().is_some_and(QmdbForest::is_leased);
        let mut guard = guard;
        if TREE_FREE_LABELS.contains(&label) || !leased(&mut guard) {
            return (guard, held_by);
        }
        self.inner.tree_waits.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let guard = self.inner.tree_back.wait_while(guard, leased).unwrap_or_else(|poisoned| poisoned_forest_guard(poisoned, label));
        (guard, "tree_lease")
    }

    /// The bookkeeping of a lock just taken: the wait is logged, the holder
    /// named, and any rename queued by [`Self::rename_or_defer`] applied before
    /// the caller sees the forest -- so every forest access that begins after
    /// a deferred rename was queued sees the block under its new hash.
    fn guard_for<'a>(
        &'a self,
        mut guard: MutexGuard<'a, Option<QmdbForest>>,
        label: &'static str,
        asked: std::time::Instant,
        held_by: &'static str,
    ) -> ForestGuard<'a> {
        let acquired = std::time::Instant::now();
        let waited = acquired.saturating_duration_since(asked);
        self.inner.occupancy.wait(label, waited);
        let waited_ms = waited.as_millis() as u64;
        if waited_ms > FOREST_LOCK_WARN_MS {
            warn!(target: "n42.qmdb", label, ms = waited_ms, held_by, "forest lock waited");
        }
        *self.inner.forest_holder.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = label;
        if self.inner.pending_rename_count.load(std::sync::atomic::Ordering::Acquire) > 0
            && let Some(forest) = guard.as_mut()
        {
            self.drain_renames(forest);
        }
        ForestGuard { guard, inner: &self.inner, label, acquired, waited_ms, held_by }
    }

    /// Applies the queued renames in the order they were queued. A failure is
    /// counted ([`OfflockCounters::failed_renames`]) and logged: the caller
    /// that queued it has already gone on. One whose sealed hash is not filed
    /// is kept as an alias and tried again later (`Inner::rename_aliases`).
    fn drain_renames(&self, forest: &mut QmdbForest) {
        if self.inner.rename_alias_count.load(std::sync::atomic::Ordering::Acquire) > 0 {
            self.retry_rename_aliases(forest);
        }
        let queued = {
            let mut pending = self.inner.pending_renames.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            self.inner.pending_rename_count.store(0, std::sync::atomic::Ordering::Release);
            std::mem::take(&mut *pending)
        };
        for rename in queued {
            let waited_ms = rename.queued_at.elapsed().as_millis() as u64;
            match apply_rename(forest, &rename) {
                Ok(()) => debug!(target: "n42.qmdb", from = %rename.from, to = %rename.to, waited_ms, "deferred rename applied"),
                Err(err) => {
                    self.inner.failed_renames.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    // A sealed hash already filed (with another root) is not
                    // aliased: the alias would name a block that is not it.
                    let aliased = forest.root_of(&rename.to).is_none();
                    warn!(
                        target: "n42.qmdb",
                        %err, from = %rename.from, alternate = ?rename.alternate, to = %rename.to, waited_ms, aliased,
                        "deferred rename failed; the block is not filed under its sealed hash"
                    );
                    if aliased {
                        self.keep_rename_alias(rename);
                    }
                }
            }
        }
    }

    /// Keeps a failed deferred rename as an alias, dropping the oldest past
    /// [`RENAME_ALIASES_KEPT`].
    fn keep_rename_alias(&self, rename: PendingRename) {
        let mut aliases = self.inner.rename_aliases.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if aliases.len() >= RENAME_ALIASES_KEPT {
            let dropped = aliases.remove(0);
            debug!(target: "n42.qmdb", from = %dropped.from, to = %dropped.to, "dropped the oldest failed-rename alias");
        }
        aliases.push(rename);
        self.inner.rename_alias_count.store(aliases.len(), std::sync::atomic::Ordering::Release);
    }

    /// Tries the kept aliases again: one whose sealed hash is now filed (by
    /// this rename or by another caller) is dropped, the rest are kept.
    fn retry_rename_aliases(&self, forest: &mut QmdbForest) {
        let mut aliases = self.inner.rename_aliases.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        aliases.retain(|rename| {
            if forest.root_of(&rename.to).is_some() {
                return false;
            }
            match apply_rename(forest, rename) {
                Ok(()) => {
                    debug!(target: "n42.qmdb", from = %rename.from, to = %rename.to, "failed deferred rename applied on retry");
                    false
                }
                Err(_) => true,
            }
        });
        self.inner.rename_alias_count.store(aliases.len(), std::sync::atomic::Ordering::Release);
    }

    /// [`Self::rename`] that does not wait behind another holder of the
    /// forest (`N42_QMDB_RENAME_DEFER`). With the lock free, the rename runs
    /// now and its result is returned ([`RenameOutcome::Applied`]); with the
    /// lock held -- by `compute_operations`, ~30 ms on a quarter of the blocks
    /// at 200k transfers -- it is queued and [`RenameOutcome::Deferred`] is
    /// returned at once. The next taker of the lock, whoever it is, applies
    /// the queue first ([`Self::lock_as`]): no forest access that starts after
    /// this call returns can see the record under `from`. `alternate` is where
    /// the build chain may have filed the record instead (`chain_alias`); it is
    /// tried when `from` is not filed.
    pub fn rename_or_defer(&self, from: B256, alternate: Option<B256>, to: B256) -> Result<RenameOutcome, NodeStateError> {
        let asked = std::time::Instant::now();
        let guard = match self.inner.forest.try_lock() {
            Ok(guard) => guard,
            Err(std::sync::TryLockError::Poisoned(poisoned)) => poisoned_forest_guard(poisoned, "rename"),
            Err(std::sync::TryLockError::WouldBlock) => {
                let mut pending = self.inner.pending_renames.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                pending.push(PendingRename { from, alternate, to, queued_at: asked });
                self.inner.pending_rename_count.store(pending.len(), std::sync::atomic::Ordering::Release);
                return Ok(RenameOutcome::Deferred);
            }
        };
        let mut guard = self.guard_for(guard, "rename", asked, "");
        let forest = guard.as_mut().ok_or(NodeStateError::Uninitialised)?;
        apply_rename(forest, &PendingRename { from, alternate, to, queued_at: asked })?;
        Ok(RenameOutcome::Applied)
    }

    /// Runs `f` on the forest under the lock taken for `label`, or fails if
    /// nothing has initialised it.
    fn with_forest<T>(
        &self,
        label: &'static str,
        f: impl FnOnce(&mut QmdbForest) -> Result<T, StateError>,
    ) -> Result<T, NodeStateError> {
        let mut guard = self.lock_as(label);
        let forest = guard.as_mut().ok_or(NodeStateError::Uninitialised)?;
        Ok(f(forest)?)
    }

    /// [`Self::with_forest`] for a QMDB root: `f` computes (and files) it
    /// and says whether it computed anything and how long the filing took;
    /// the split ([`RootSplit`]) is kept under `key` for
    /// [`Self::take_root_split`].
    fn with_forest_root<T>(
        &self,
        label: &'static str,
        key: B256,
        f: impl FnOnce(&mut QmdbForest) -> Result<(T, Option<u64>), StateError>,
    ) -> Result<T, NodeStateError> {
        let before = RootCounters::now();
        let mut guard = self.lock_as(label);
        let mut split = RootSplit { lock_wait_ms: guard.waited_ms, held_by: guard.held_by, ..RootSplit::default() };
        let forest = guard.as_mut().ok_or(NodeStateError::Uninitialised)?;
        let (value, publish_us) = f(forest)?;
        if let Some(publish_us) = publish_us {
            fill_split(forest, &mut split, publish_us);
        }
        drop(guard);
        before.finish(&mut split);
        self.keep_split(key, split);
        Ok(value)
    }

    /// Keeps a root's split under `key` for [`Self::take_root_split`].
    fn keep_split(&self, key: B256, split: RootSplit) {
        let mut splits = self.inner.root_splits.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if splits.len() >= ROOT_SPLITS_KEPT {
            splits.pop_front();
        }
        splits.push_back((key, split));
    }

    /// [`Self::with_forest_root`] on a leased tree (`N42_QMDB_COMPUTE_OFFLOCK`):
    /// a short hold answers from `held` or stands the tree at `parent` and
    /// leases it; the root is computed with no lock held; a second short hold
    /// puts the tree back, files the result as pending work and runs `file`
    /// on it (the caller's insert). Takers that need the tree wait for it
    /// meanwhile, and nothing can move it underneath: every move goes through
    /// the tree. A rename of the parent while it was out is followed (the
    /// block is filed on the new hash) and counted. A panic in the
    /// computation puts the tree back before it unwinds.
    #[allow(clippy::too_many_arguments)] // hot-path helper; the argument list is kept
    fn with_leased_root<T>(
        &self,
        label: &'static str,
        key: B256,
        parent: B256,
        ops: QmdbOps,
        pre_leaves: Option<n42_twig_core::qmdb_compat::LeafHashes>,
        apply_pool: Option<&rayon::ThreadPool>,
        run: Option<u64>,
        held: impl Fn(&mut QmdbForest) -> Option<T>,
        file: impl FnOnce(&mut QmdbForest, PreparedBlock) -> Result<T, StateError>,
    ) -> Result<T, NodeStateError> {
        let before = RootCounters::now();
        let mut ops = ops;
        let mut guard = self.lock_as(label);
        let mut split = RootSplit { lock_wait_ms: guard.waited_ms, held_by: guard.held_by, ..RootSplit::default() };
        let forest = guard.as_mut().ok_or(NodeStateError::Uninitialised)?;
        if let Some(value) = held(forest) {
            drop(guard);
            before.finish(&mut split);
            self.keep_split(key, split);
            return Ok(value);
        }
        // `N42_QMDB_PARALLEL_APPLY`: a block not held yet has its leaf hashes
        // computed with the lock let go, before the lease, so the tree is out
        // only for what needs it; the lock is then taken again and the block
        // looked for again (another caller may have filed it meanwhile).
        // Leaf hashes the caller computed before it asked
        // (`compute_operations_with_leaves`) take the place of these; hashes
        // of other operations are ignored by the apply.
        let mut leaves = pre_leaves;
        if leaves.is_none() && n42_twig_core::qmdb_compat::parallel_apply() {
            drop(guard);
            if !ops.is_sorted() {
                ops.sort();
            }
            leaves = Some(n42_twig_core::qmdb_compat::LeafHashes::of(&ops));
            guard = self.lock_as(label);
            split.lock_wait_ms += guard.waited_ms;
            let held_again = held(guard.as_mut().ok_or(NodeStateError::Uninitialised)?);
            if let Some(value) = held_again {
                drop(guard);
                before.finish(&mut split);
                self.keep_split(key, split);
                return Ok(value);
            }
        }
        let forest = guard.as_mut().ok_or(NodeStateError::Uninitialised)?;
        let mut lease = forest.lease_tree_for(parent, run)?;
        let leased_at = std::time::Instant::now();
        drop(guard);
        // Only the apply goes to `apply_pool`: nothing that waits for the
        // tree or the lock runs there (`compute_operations_on_pool`).
        let computed = on_apply_pool(apply_pool, || {
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                #[cfg(test)]
                self.run_during_lease();
                lease.compute_with_leaves(ops, leaves.as_ref())
            }))
        });
        let mut guard = self.lock_as("lease_return");
        self.inner.occupancy.hold("tree_lease", leased_at.elapsed());
        split.lock_wait_ms += guard.waited_ms;
        let Some(forest) = guard.as_mut() else { return Err(NodeStateError::Uninitialised) };
        let computed = match computed {
            Ok(computed) => computed,
            Err(panic) => {
                let _ = forest.return_tree(lease, Err(StateError::TreeLeased));
                // The apply panicked part way into the block on the leased
                // tree, which is back with `tip` still naming the parent:
                // nothing computed on it again could be trusted.
                forest.poison(format!("a panic during the leased root computation on parent {parent} ({label})"));
                self.inner.tree_back.notify_all();
                let trimmed = forest.take_deferred_release();
                drop(guard);
                release_off_lock(self.inner.canonical_number.load(std::sync::atomic::Ordering::Relaxed), trimmed);
                std::panic::resume_unwind(panic);
            }
        };
        let returned = forest.return_tree(lease, computed);
        self.inner.tree_back.notify_all();
        self.inner.leased_roots.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        // What a deferred head move's trim evicted on the return
        // (`N42_QMDB_CANONICAL_DEFER`), freed once the lock is let go.
        let trimmed = forest.take_deferred_release();
        let (prepared, renamed) = match returned {
            Ok(returned) => returned,
            Err(err) => {
                drop(guard);
                release_off_lock(self.inner.canonical_number.load(std::sync::atomic::Ordering::Relaxed), trimmed);
                return Err(err.into());
            }
        };
        if renamed {
            self.inner.renamed_parents.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        let filed = std::time::Instant::now();
        let value = file(forest, prepared);
        fill_split(forest, &mut split, filed.elapsed().as_micros() as u64);
        drop(guard);
        release_off_lock(self.inner.canonical_number.load(std::sync::atomic::Ordering::Relaxed), trimmed);
        let value = value?;
        before.finish(&mut split);
        self.keep_split(key, split);
        Ok(value)
    }

    /// Runs the hook [`Self::set_during_lease`] left, once.
    #[cfg(test)]
    fn run_during_lease(&self) {
        let hook = self.inner.during_lease.lock().unwrap_or_else(std::sync::PoisonError::into_inner).take();
        if let Some(hook) = hook {
            hook();
        }
    }

    /// Runs `hook` inside the next lease, on the computing thread, just
    /// before its computation.
    #[cfg(test)]
    pub(crate) fn set_during_lease(&self, hook: Box<dyn FnOnce() + Send>) {
        *self.inner.during_lease.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(hook);
    }

    /// Runs the hook [`Self::set_after_look`] left, once.
    #[cfg(test)]
    fn run_after_look(&self) {
        let hook = self.inner.after_look.lock().unwrap_or_else(std::sync::PoisonError::into_inner).take();
        if let Some(hook) = hook {
            hook();
        }
    }

    /// Runs `hook` in the next [`Self::insert_block_operations`], after it
    /// looked whether the block is filed.
    #[cfg(test)]
    pub(crate) fn set_after_look(&self, hook: Box<dyn FnOnce() + Send>) {
        *self.inner.after_look.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(hook);
    }

    /// Where the root last computed under `key` spent its time: the block's
    /// hash for [`Self::insert_block_operations`] and
    /// [`Self::validate_block_operations`], the parent's for
    /// [`Self::compute_operations`]. Taken once; the last
    /// [`ROOT_SPLITS_KEPT`] are kept.
    pub fn take_root_split(&self, key: &B256) -> Option<RootSplit> {
        let mut splits = self.inner.root_splits.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let at = splits.iter().rposition(|(k, _)| k == key)?;
        splits.remove(at).map(|(_, split)| split)
    }

    /// Reads an exact persisted historical root without moving the live forest.
    /// Call at startup, before persistence and compaction tasks are running.
    /// Entry-file reconstruction must be read-only: opening an older prefix for
    /// normal recovery would truncate entries belonging to the database head.
    ///
    /// The rebuilt root is compared with the one recorded when the block was
    /// persisted (`forest.roots`), as a restart's head root is: it goes into
    /// the next header under deferred execution (audit 2026-10 round 2,
    /// R2-Q5). No record, or an unreadable one, skips the comparison.
    pub fn persisted_state_root(&self, number: u64, hash: B256) -> Result<B256, NodeStateError> {
        let restored = self.rebuild_persisted_state_root(number, hash)?;
        match HeadRoots::read(&self.head_roots_path(), number, hash) {
            Ok(Some(recorded)) if recorded != restored => {
                tracing::error!(target: "n42.qmdb", block = number, %hash, %recorded, %restored, "the rebuilt historical QMDB root disagrees with its record");
                Err(NodeStateError::RestoredRootMismatch { number, hash, recorded, restored })
            }
            Ok(_) => Ok(restored),
            Err(error) => {
                warn!(target: "n42.qmdb", %error, block = number, "forest.roots could not be read; the historical root goes unchecked");
                Ok(restored)
            }
        }
    }

    /// The entry-file checkpoint at `(number, hash)`, from the live checkpoint
    /// or a fold's archive and the logs; `None` when they do not reach it.
    fn persisted_checkpoint(&self, number: u64, hash: B256) -> Result<Option<ForestCheckpoint>, NodeStateError> {
        let Some(mut checkpoint) = read_ckpt(&self.ckpt_path())? else { return Ok(None) };
        if !ForestCheckpoint::reads(checkpoint.version) {
            return Ok(None);
        }
        if checkpoint.head_number > number {
            let Some(archived) = self.archived_file_checkpoint((number, hash))? else { return Ok(None) };
            checkpoint = archived;
        }
        if checkpoint.head_hash != hash {
            checkpoint = replay_delta_log(&self.sealed_log_path(), checkpoint, Some(hash))?.0;
        }
        // By its hash: it may be another block of the same height.
        if checkpoint.head_hash != hash {
            checkpoint = replay_delta_log(&self.delta_log_path(), checkpoint, Some(hash))?.0;
        }
        Ok(((checkpoint.head_number, checkpoint.head_hash) == (number, hash)).then_some(checkpoint))
    }

    /// Files the blocks below the restored head, so a sibling of the head can
    /// be executed and become canonical after a restart. `below` names them
    /// newest first, each with the root its state has (the next header
    /// carries it). Only memory changes. Returns how many were filed and, if
    /// not all, the first one left out and why; the start goes on either way.
    pub fn restore_below_head(&self, below: &[(u64, B256, B256)]) -> (usize, Option<LeftOut>) {
        // A fold the start resumed replaces the files read here.
        self.wait_for_compaction();
        let mut newer = None;
        for (filed, &(number, hash, root)) in below.iter().enumerate() {
            let mut step = || -> Result<ForestCheckpoint, String> {
                let block = match newer.take() {
                    Some(block) => block,
                    None => {
                        let head = self.with_forest("restore_below_head", |forest| Ok(forest.head())).map_err(|e| e.to_string())?;
                        self.persisted_checkpoint(head.0, head.1)
                            .map_err(|e| e.to_string())?
                            .ok_or("the head's own checkpoint is not readable")?
                    }
                };
                let parent = self
                    .persisted_checkpoint(number, hash)
                    .map_err(|e| e.to_string())?
                    .ok_or("the QMDB log does not reach it")?;
                match HeadRoots::read(&self.head_roots_path(), number, hash) {
                    Ok(Some(recorded)) if recorded != root => {
                        return Err(format!("its recorded root {recorded} is not the root {root} the next header carries"));
                    }
                    Ok(_) => {}
                    Err(error) => return Err(format!("forest.roots: {error}")),
                }
                self.with_forest("restore_below_head", |forest| forest.restore_parent(&block, &parent, root))
                    .map_err(|e| e.to_string())?;
                Ok(parent)
            };
            match step() {
                Ok(parent) => newer = Some(parent),
                Err(why) => return (filed, Some(((number, hash), why))),
            }
        }
        (below.len(), None)
    }

    /// Whether the forest's entries live in a file.
    pub fn entries_in_file(&self) -> bool {
        self.inner.entry_file
    }

    /// [`Self::persisted_state_root`] without the record check.
    fn rebuild_persisted_state_root(&self, number: u64, hash: B256) -> Result<B256, NodeStateError> {
        let unavailable = || NodeStateError::RecoveryFrontier(format!("no persisted root for block {number} ({hash})"));
        if let Some(mut checkpoint) = read_ckpt(&self.ckpt_path())? {
            if !ForestCheckpoint::reads(checkpoint.version) {
                return Err(unavailable());
            }
            if checkpoint.head_number > number {
                // A fold that ran ahead of the database archived the
                // checkpoint it replaced with the segment it folded; the
                // live entry file still holds that cursor's prefix, as the
                // heap branch below reads its archived snapshot.
                match self.archived_file_checkpoint((number, hash))? {
                    Some(archived) => checkpoint = archived,
                    None => {
                        return self
                            .parent_root_from_frontier((checkpoint.head_number, checkpoint.head_hash), (number, hash));
                    }
                }
            }
            if checkpoint.head_hash != hash {
                checkpoint = replay_delta_log(&self.sealed_log_path(), checkpoint, Some(hash))?.0;
            }
            if checkpoint.head_hash != hash {
                checkpoint = replay_delta_log(&self.delta_log_path(), checkpoint, Some(hash))?.0;
            }
            if (checkpoint.head_number, checkpoint.head_hash) != (number, hash) {
                return Err(unavailable());
            }
            let (tree, kept) = n42_twig_core::qmdb_compat::QmdbCompatTree::from_entry_file_readonly(
                &self.entry_file_path(),
                checkpoint.next_slot,
                &checkpoint.active,
            )
            .map_err(|error| NodeStateError::RecoveryFrontier(error.to_string()))?;
            if kept != checkpoint.next_slot {
                return Err(unavailable());
            }
            return Ok(B256::from(tree.root()));
        }
        let Some(mut snapshot) = read_snapshot(&self.snapshot_path())? else {
            if number == 0 && hash == self.inner.chain.genesis_hash() {
                return Ok(self.inner.chain.genesis_header.state_root);
            }
            return Err(unavailable());
        };
        if snapshot.head_number > number {
            if let Some(historical) = self.archived_heap_snapshot((number, hash))? {
                return Ok(QmdbForest::from_snapshot(&historical)?.root());
            }
            return self.parent_root_from_frontier((snapshot.head_number, snapshot.head_hash), (number, hash));
        }
        if snapshot.head_hash != hash {
            snapshot = replay_delta_log(&self.sealed_log_path(), snapshot, Some(hash))?.0;
        }
        if snapshot.head_number < number {
            snapshot = replay_delta_log(&self.delta_log_path(), snapshot, Some(hash))?.0;
        }
        if (snapshot.head_number, snapshot.head_hash) != (number, hash) {
            return Err(unavailable());
        }
        Ok(QmdbForest::from_snapshot(&snapshot)?.root())
    }

    /// Supplies a database-transaction durability boundary for archive retirement.
    /// Without a readable boundary, recovery history is retained rather than guessed.
    pub fn set_durable_head_reader(&self, reader: impl Fn() -> Option<u64> + Send + Sync + 'static) {
        *self.inner.durable_head_reader.lock().unwrap_or_else(|p| p.into_inner()) = Some(Arc::new(reader));
    }

    fn prune_heap_archives(&self) -> Result<(), NodeStateError> {
        let reader = self.inner.durable_head_reader.lock().unwrap_or_else(|p| p.into_inner()).clone();
        let Some(durable) = reader.and_then(|reader| reader()) else { return Ok(()) };
        let root = self.inner.dir.join("recovery-archive");
        let entries = match std::fs::read_dir(&root) {
            Ok(entries) => entries,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(source) => return Err(NodeStateError::Io { path: root, source }),
        };
        let mut retired = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|source| NodeStateError::Io { path: root.clone(), source })?;
            let name = entry.file_name();
            let Some(number) = archive_label_number(&name.to_string_lossy()) else { continue };
            // Retain the database head's parent frontier as well as its head,
            // and the margin an unwind could take it back by.
            if number.checked_add(1 + ARCHIVE_RETIRE_MARGIN).is_none_or(|boundary| boundary >= durable) { continue; }
            retired.push((number, entry.path()));
        }
        // Oldest first, so an interrupted pass leaves the newest history.
        retired.sort();
        for (_, path) in retired {
            std::fs::remove_dir_all(&path).map_err(|source| NodeStateError::Io { path, source })?;
        }
        std::fs::File::open(&root).and_then(|f| f.sync_all()).map_err(|source| NodeStateError::Io { path: root, source })
    }

    // Heap checkpoints may follow canonical execution ahead of the EL's
    // database transaction. Keep the overwritten base and folded log together.
    fn archive_heap_pair(&self, label: &str, log: &Path) -> Result<(), NodeStateError> {
        self.archive_pair(label, &self.snapshot_path(), log).map(drop)
    }

    /// Hard-links `base` (the checkpoint about to be replaced: `forest.bin`
    /// or `forest.ckpt`, under its own name) and `log` into a new directory
    /// `recovery-archive/<label>-<pid>-<sequence>`, made durable before it
    /// takes its name. Both storage modes archive through here, so a datadir
    /// has one archive scheme.
    fn archive_pair(&self, label: &str, base: &Path, log: &Path) -> Result<PathBuf, NodeStateError> {
        let root = self.inner.dir.join("recovery-archive");
        let io = |path: &Path, source| NodeStateError::Io { path: path.to_path_buf(), source };
        std::fs::create_dir_all(&root).map_err(|e| io(&root, e))?;
        std::fs::File::open(&self.inner.dir).and_then(|f| f.sync_all()).map_err(|e| io(&root, e))?;
        static SEQUENCE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let (target, temporary) = loop {
            let sequence = SEQUENCE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let target = root.join(format!("{label}-{}-{sequence}", std::process::id()));
            let temporary = root.join(format!(".pending-{}-{sequence}", std::process::id()));
            if !target.exists() && !temporary.exists() { break (target, temporary); }
        };
        std::fs::create_dir(&temporary).map_err(|e| io(&temporary, e))?;
        let base_name = base.file_name().ok_or_else(|| io(base, std::io::Error::other("checkpoint path has no file name")))?;
        std::fs::hard_link(base, temporary.join(base_name)).map_err(|e| io(&temporary, e))?;
        if log.exists() {
            let archived_log = temporary.join("forest.log");
            if label.starts_with("rollback-") {
                // The current log can be truncated or appended after an
                // interrupted rollback. Its archive must own independent bytes.
                std::fs::copy(log, &archived_log).map_err(|e| io(&temporary, e))?;
                std::fs::File::open(&archived_log).and_then(|f| f.sync_all()).map_err(|e| io(&temporary, e))?;
            } else {
                std::fs::hard_link(log, archived_log).map_err(|e| io(&temporary, e))?;
            }
        } else {
            std::fs::File::create(temporary.join("forest.log")).and_then(|f| f.sync_all()).map_err(|e| io(&temporary, e))?;
        }
        if label.starts_with("rollback-") && self.sealed_log_path().exists() {
            std::fs::hard_link(self.sealed_log_path(), temporary.join("forest.log.sealed")).map_err(|e| io(&temporary, e))?;
        }
        std::fs::File::open(&temporary).and_then(|f| f.sync_all()).map_err(|e| io(&temporary, e))?;
        std::fs::rename(&temporary, &target).map_err(|e| io(&target, e))?;
        std::fs::File::open(&root).and_then(|f| f.sync_all()).map_err(|e| io(&root, e))?;
        Ok(target)
    }

    fn archived_heap_snapshot(&self, target: (u64, B256)) -> Result<Option<ForestSnapshot>, NodeStateError> {
        let root = self.inner.dir.join("recovery-archive");
        let entries = match std::fs::read_dir(&root) {
            Ok(entries) => entries,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(source) => return Err(NodeStateError::Io { path: root, source }),
        };
        let mut paths = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|source| NodeStateError::Io { path: root.clone(), source })?;
            if entry.file_name().to_string_lossy().starts_with('.') { continue; }
            paths.push(entry.path());
        }
        paths.sort();
        for path in paths.into_iter().rev() {
            let Some(snapshot) = read_snapshot(&path.join("forest.bin"))? else { continue };
            if snapshot.head_number > target.0 { continue; }
            let (snapshot, _) = replay_delta_log(&path.join("forest.log.sealed"), snapshot, Some(target.1))?;
            let (snapshot, _) = replay_delta_log(&path.join("forest.log"), snapshot, Some(target.1))?;
            if (snapshot.head_number, snapshot.head_hash) == target {
                return Ok(Some(snapshot));
            }
        }
        Ok(None)
    }

    /// The file-mode twin of [`Self::archived_heap_snapshot`]: the newest
    /// archived `forest.ckpt` at or below `target`, with its archived
    /// segment replayed up to `target`. Heap archives (no `forest.ckpt`)
    /// are skipped. The entries stay in the live entry file, which only
    /// ever grows past the archived cursor.
    fn archived_file_checkpoint(&self, target: (u64, B256)) -> Result<Option<ForestCheckpoint>, NodeStateError> {
        let root = self.inner.dir.join("recovery-archive");
        let entries = match std::fs::read_dir(&root) {
            Ok(entries) => entries,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(source) => return Err(NodeStateError::Io { path: root, source }),
        };
        let mut paths = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|source| NodeStateError::Io { path: root.clone(), source })?;
            if entry.file_name().to_string_lossy().starts_with('.') { continue; }
            paths.push(entry.path());
        }
        paths.sort();
        for path in paths.into_iter().rev() {
            // A rollback archive holds a checkpoint and logs set aside over
            // entries since cut away: kept to inspect, never a way back.
            if path.file_name().is_some_and(|name| name.to_string_lossy().starts_with("rollback-")) {
                continue;
            }
            let Some(ckpt) = read_ckpt(&path.join("forest.ckpt"))? else { continue };
            if ckpt.head_number > target.0 { continue; }
            let (ckpt, _) = replay_delta_log(&path.join("forest.log"), ckpt, Some(target.1))?;
            if (ckpt.head_number, ckpt.head_hash) == target {
                return Ok(Some(ckpt));
            }
        }
        Ok(None)
    }

    /// A file-mode restart whose `forest.ckpt` a fold has moved past the
    /// database's head: the state at `head` comes from the fold's archive
    /// (the checkpoint it replaced plus the segment it folded), the entry
    /// file is cut back to that cursor, and the live checkpoint is rewritten
    /// at `head`. Without an archive that reaches `head` the restart is
    /// refused as before.
    fn restore_file_mode_from_archive(
        &self,
        head: (u64, B256),
        live: &ForestCheckpoint,
        cursor: &mut PersistCursor,
    ) -> Result<QmdbForest, NodeStateError> {
        let (head_number, head_hash) = head;
        let Some(restored) = self.archived_file_checkpoint(head)? else {
            return Err(NodeStateError::SnapshotMismatch {
                snapshot_number: live.head_number,
                snapshot_hash: live.head_hash,
                head_number,
                head_hash,
            });
        };
        let started = std::time::Instant::now();
        // Rebuilt and checked before any live file changes: a wrong root
        // leaves the checkpoint and logs as they were. The rebuild cuts the
        // entry file to the restored cursor, as every file-mode restart does.
        let forest = QmdbForest::from_entry_file(&restored, &self.entry_file_path())?;
        self.check_restored_root(head, forest.root())?;
        // The live log and any sealed segment continue from the fold head,
        // past the database's head; they stand on entries just cut away.
        // They are set aside with the future checkpoint as a `rollback-*`
        // archive, as heap mode does, for inspection (audit 2026-10 D-9),
        // then go before the checkpoint is replaced: a crash in between
        // finds the live checkpoint still past the head and comes back here.
        self.archive_pair(&format!("rollback-{:020}-{:x}", head_number, head_hash), &self.ckpt_path(), &self.delta_log_path())?;
        for future in [self.delta_log_path(), self.sealed_log_path()] {
            match std::fs::remove_file(&future) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(source) => return Err(NodeStateError::Io { path: future, source }),
            }
        }
        std::fs::File::open(&self.inner.dir)
            .and_then(|f| f.sync_all())
            .map_err(|source| NodeStateError::Io { path: self.inner.dir.clone(), source })?;
        let checkpoint_len = write_ckpt(&self.ckpt_path(), &restored, &mut CompactPhases::default())?;
        *cursor = PersistCursor {
            head: restored.head_hash,
            next_slot: restored.next_slot,
            log_len: 0,
            checkpoint_len,
            compacting: false,
            sealed: None,
        };
        info!(
            target: "n42.qmdb",
            block = head_number, %head_hash, checkpoint_block = live.head_number, slots = restored.next_slot,
            rebuild_ms = started.elapsed().as_millis() as u64,
            "restored the QMDB forest from a fold archive: the checkpoint was ahead of the database",
        );
        Ok(forest)
    }

    fn frontier_path(&self) -> PathBuf {
        self.inner.dir.join("forest.frontiers")
    }

    fn read_frontier_bytes(&self) -> Result<Option<Vec<u8>>, NodeStateError> {
        use std::io::Read;
        let path = self.frontier_path();
        let file = match std::fs::File::open(&path) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(source) => return Err(NodeStateError::Io { path, source }),
        };
        let mut bytes = Vec::new();
        file.take(1025).read_to_end(&mut bytes).map_err(|source| NodeStateError::Io { path, source })?;
        Ok(Some(bytes))
    }

    fn checkpoint_frontier(&self, head: (u64, B256)) -> Result<Option<crate::recovery_frontier::Frontier>, NodeStateError> {
        let Some(bytes) = self.read_frontier_bytes()? else { return Ok(None) };
        let records = crate::recovery_frontier::decode(&bytes, self.inner.chain.genesis.config.chain_id, self.inner.chain.genesis_hash())
            .map_err(NodeStateError::RecoveryFrontier)?;
        Ok(records.into_iter().flatten().find(|record| (record.number, record.hash) == head))
    }

    fn parent_root_from_frontier(&self, checkpoint: (u64, B256), parent: (u64, B256)) -> Result<B256, NodeStateError> {
        if parent.0.checked_add(1) == Some(checkpoint.0)
            && let Some(frontier) = self.checkpoint_frontier(checkpoint)?
            && frontier.parent_hash == parent.1
        {
            return Ok(frontier.parent_root);
        }
        Err(NodeStateError::RecoveryFrontier(format!(
            "checkpoint {} ({}) has no matching parent result for {} ({})",
            checkpoint.0, checkpoint.1, parent.0, parent.1
        )))
    }

    /// Records a canonical parent reconstructed from legacy checkpoint/log data
    /// before initialisation may resume a compaction or migrate to entry-file mode.
    pub fn remember_checkpoint_parent(&self, head: (u64, B256), parent_hash: B256, parent_root: B256) -> Result<(), NodeStateError> {
        use crate::recovery_frontier::{Frontier, update};
        let _write = self.inner.frontier_write.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let previous = self.read_frontier_bytes()?;
        let bytes = update(
            previous.as_deref(),
            self.inner.chain.genesis.config.chain_id,
            self.inner.chain.genesis_hash(),
            Frontier { number: head.0, hash: head.1, parent_hash, parent_root },
        )
        .map_err(NodeStateError::RecoveryFrontier)?;
        if previous.as_deref() == Some(bytes.as_slice()) {
            return Ok(());
        }
        let path = self.frontier_path();
        std::fs::create_dir_all(&self.inner.dir).map_err(|source| NodeStateError::Io { path: self.inner.dir.clone(), source })?;
        write_durably(&path.with_extension("frontiers.tmp"), &path, &bytes, &mut CompactPhases::default())
            .map_err(|source| NodeStateError::Io { path, source })
    }

    fn save_checkpoint_frontier(&self, head: (u64, B256)) -> Result<(), NodeStateError> {
        if head.0 == 0
            || reth_chainspec::qmdb::deferred_execution_depth_at(&self.inner.chain.genesis, self.inner.chain.genesis.timestamp) != 2
        {
            return Ok(());
        }
        if self.checkpoint_frontier(head)?.is_some() {
            return Ok(());
        }
        let parent = self.lock_as("root_of").as_ref().and_then(|forest| forest.checkpoint_parent(&head.1));
        let Some((number, parent_hash, parent_root)) = parent else {
            return Err(NodeStateError::RecoveryFrontier(format!("cannot compact block {} ({}) without its parent root", head.0, head.1)));
        };
        if number != head.0 {
            return Err(NodeStateError::RecoveryFrontier("checkpoint number mismatch".into()));
        }
        self.remember_checkpoint_parent(head, parent_hash, parent_root)
    }

    /// Restores the trees for a database whose canonical head is `head`.
    ///
    /// From the snapshot if it matches the head; from the alloc if the database
    /// is at genesis; otherwise an error, since a QMDB chain cannot start from
    /// execution state alone. Idempotent once initialised.
    pub fn initialize(&self, head: (u64, B256)) -> Result<(), NodeStateError> {
        // Both locks, in the order every other path takes them: the persistence
        // cursor first, then the forest. Taking them the other way round here
        // would be a lock-order inversion against `on_canonical`, and the only
        // thing keeping it from deadlocking would be that initialisation
        // happens to finish before the canonical follower is spawned.
        let mut cursor = self.cursor();
        let mut guard = self.lock_as("initialize");
        if guard.is_some() {
            return Ok(());
        }
        crate::import_sign::check_startable(&self.inner.dir).map_err(NodeStateError::ImportUnusable)?;
        let (head_number, head_hash) = head;
        let history_mode = self.checked_history_mode()?;
        if self.inner.entry_file {
            let mut forest = with_configured_retention(self.initialize_file_mode(head, &mut cursor)?);
            // The file holds the head's branch now, durably; so must the
            // record of its root before the kept one goes.
            let recorded = match self.inner.kept_root.get() {
                Some((at, root)) if *at == head => {
                    let path = self.head_roots_path();
                    HeadRoots::write(&path, &[(head.0, head.1, *root)]).and_then(|()| HeadRoots::sync(&path))
                }
                _ => Ok(()),
            };
            if let Err(error) = recorded.and_then(|()| n42_qmdb_state::kept::forget_below(&self.entry_file_path(), u64::MAX)) {
                warn!(target: "n42.qmdb", %error, "could not drop kept QMDB entries");
            }
            if history_mode.is_on() {
                // The worker reads the entry log's offsets through a weak
                // handle: history never keeps the node state alive. At open
                // (this thread holds the forest's lock) they come from the
                // forest directly.
                let weak = Arc::downgrade(&self.inner);
                let offsets: crate::history::OffsetsSource = Arc::new(move || {
                    let inner = weak.upgrade()?;
                    Self { inner }.lock_as("history_probe").as_ref()?.entry_offsets_reader()
                });
                let at_open = forest.entry_offsets_reader();
                let relocated_bytes = forest.entry_stats().relocated_bytes;
                let config = self
                    .inner
                    .history_config
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .unwrap_or_else(|| crate::history::HistoryConfig::new(history_mode));
                let opened = crate::history::QmdbHistory::open(
                    &self.inner.dir,
                    crate::history::HistoryConfig { mode: history_mode, ..config },
                    forest.head(),
                    || forest.checkpoint().map_err(|error| error.to_string()),
                    at_open,
                    relocated_bytes,
                    offsets,
                )
                .map_err(|error| NodeStateError::History(error.to_string()))?;
                let _ = self.inner.history.set(Arc::new(opened));
            }
            if self.inner.read_view_wanted.load(std::sync::atomic::Ordering::Relaxed) {
                self.build_read_view(&mut forest, head);
            }
            if cursor.head == forest.head().1 {
                self.inner.entry_compaction.note_logged(forest.head().0, cursor.next_slot);
            }
            *guard = Some(self.with_test_mislabel(self.with_persist_check(forest)));
            if self.inner.entry_compaction.config().enabled {
                self.spawn_entry_compaction();
            }
            return Ok(());
        }
        let path = self.snapshot_path();

        let log_path = self.delta_log_path();

        let forest = match read_snapshot(&path)? {
            Some(mut checkpoint) => {
                if checkpoint.head_number > head_number {
                    let restored = self.archived_heap_snapshot(head)?.ok_or(NodeStateError::SnapshotMismatch {
                        snapshot_number: checkpoint.head_number, snapshot_hash: checkpoint.head_hash,
                        head_number, head_hash,
                    })?;
                    self.archive_heap_pair(&format!("rollback-{:020}-{:x}", head_number, head_hash), &log_path)?;
                    write_snapshot(&path, &restored, &mut CompactPhases::default())?;
                    // These future records remain in the immutable archive;
                    // certified bodies will be validated again by EL replay.
                    for future in [log_path.clone(), self.sealed_log_path()] {
                        match std::fs::remove_file(&future) {
                            Ok(()) => {},
                            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {},
                            Err(source) => return Err(NodeStateError::Io { path: future, source }),
                        }
                    }
                    std::fs::File::open(&self.inner.dir).and_then(|f| f.sync_all())
                        .map_err(|source| NodeStateError::Io { path: self.inner.dir.clone(), source })?;
                    checkpoint = restored;
                }
                let checkpoint_len = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
                // A segment a compaction had sealed but not folded in when the
                // node last stopped comes first: the log's deltas continue
                // from its end. What the checkpoint already covers is skipped.
                let sealed_path = self.sealed_log_path();
                let sealed = sealed_path.exists();
                let (checkpoint, sealed_head) = if sealed {
                    let (state, _) = replay_delta_log(&sealed_path, checkpoint, Some(head_hash))?;
                    let at = (state.head_number, state.head_hash);
                    (state, Some(at))
                } else {
                    (checkpoint, None)
                };
                // Walk the log forward until the state stands at the head the
                // database is at. The log can end short of it (a delta was lost
                // to a crash) or run past it (the forest followed blocks the
                // database had not persisted); only the first is an error.
                let (snapshot, log_len) =
                    replay_delta_log(&log_path, checkpoint, Some(head_hash))?;
                if snapshot.head_hash != head_hash {
                    return Err(NodeStateError::SnapshotMismatch {
                        snapshot_number: snapshot.head_number,
                        snapshot_hash: snapshot.head_hash,
                        head_number,
                        head_hash,
                    });
                }
                *cursor = PersistCursor {
                    head: snapshot.head_hash,
                    next_slot: snapshot.tree.next_slot,
                    log_len,
                    checkpoint_len,
                    compacting: false,
                    sealed: None,
                };
                info!(
                    target: "n42.qmdb",
                    block = head_number, %head_hash, log_bytes = log_len, sealed,
                    "restored the QMDB forest",
                );
                let forest = QmdbForest::from_snapshot(&snapshot)?;
                self.check_restored_root((snapshot.head_number, snapshot.head_hash), forest.root())?;
                // The interrupted compaction resumes: the segment is folded
                // into the checkpoint as it would have been.
                if let Some(sealed_head) = sealed_head {
                    self.spawn_compaction(&mut cursor, sealed_head);
                }
                forest
            }
            None if head_number == 0 => {
                let chain = &self.inner.chain;
                let forest =
                    QmdbForest::genesis(head_hash, &changes_from_alloc(&chain.genesis.alloc))?;
                let header_root = chain.genesis_header.state_root;
                if forest.root() != header_root {
                    return Err(NodeStateError::GenesisRootMismatch {
                        computed: forest.root(),
                        header: header_root,
                    });
                }
                info!(target: "n42.qmdb", root = %forest.root(), "seeded the QMDB forest from the genesis alloc");
                // The genesis forest is checkpointed at once, so the delta log
                // starts at genesis. The forest settles canonical blocks before
                // the database persists them, so a crash before the first
                // persistence leaves the database at genesis and the log ahead
                // of it; a restart then stops the replay at genesis. With the
                // first checkpoint at block 1 instead, no replay could reach
                // genesis and the node could not start again. The alloc is
                // small, so this costs one small write.
                // Any log or segment here belongs to no checkpoint: there is
                // none. They go before the checkpoint is written.
                remove_file_logged(&log_path);
                remove_file_logged(self.sealed_log_path());
                let mut forest = forest;
                let snapshot = forest.snapshot()?;
                forest.forget_changes();
                let checkpoint_len = write_snapshot(&path, &snapshot, &mut CompactPhases::default())?;
                self.record_head_roots(&[(0, snapshot.head_hash, Some(header_root))]);
                *cursor = PersistCursor {
                    head: snapshot.head_hash,
                    next_slot: snapshot.tree.next_slot,
                    log_len: 0,
                    checkpoint_len,
                    compacting: false,
                    sealed: None,
                };
                forest
            }
            None => {
                return Err(NodeStateError::NoSnapshot { path, head_number });
            }
        };
        *guard = Some(self.configured(forest)?);
        Ok(())
    }

    /// [`Self::initialize`] with the entries in the file: from `forest.ckpt`
    /// plus the logs and the entry file; from a version-1 checkpoint
    /// (`forest.bin`, every entry inside) by writing the entry file once;
    /// or from the genesis alloc. The cursor is left describing the files.
    fn initialize_file_mode(&self, head: (u64, B256), cursor: &mut PersistCursor) -> Result<QmdbForest, NodeStateError> {
        let (head_number, head_hash) = head;
        let ckpt_path = self.ckpt_path();
        let entry_path = self.entry_file_path();
        let log_path = self.delta_log_path();
        if let Some(ckpt) = read_ckpt(&ckpt_path)? {
            // The node may have ended while the tree stood on another branch
            // than the database's head.
            let kept = n42_qmdb_state::kept::put_back(&entry_path, head)
                .map_err(|error| NodeStateError::KeptEntries { number: head_number, hash: head_hash, why: error.to_string() })?;
            if kept.written > 0 {
                info!(target: "n42.qmdb", block = head_number, %head_hash, blocks = kept.written, "wrote the entries of the head's branch back");
            }
            if let Some(root) = kept.root {
                let _ = self.inner.kept_root.set((head, root));
            }
            self.refuse_unchecked_branch(head, (ckpt.head_number, ckpt.head_hash))?;
            if ckpt.head_number > head_number {
                // A fold sealed the log at the forest's head, which runs
                // ahead of the database's by the persistence lag.
                return self.restore_file_mode_from_archive(head, &ckpt, cursor);
            }
            let live = ckpt.clone();
            let checkpoint_len = std::fs::metadata(&ckpt_path).map(|m| m.len()).unwrap_or(0);
            let sealed_path = self.sealed_log_path();
            let sealed = sealed_path.exists();
            let (ckpt, sealed_head) = if sealed {
                let (state, _) = replay_delta_log(&sealed_path, ckpt, Some(head_hash))?;
                let at = (state.head_number, state.head_hash);
                (state, Some(at))
            } else {
                (ckpt, None)
            };
            let (ckpt, log_len) = replay_delta_log(&log_path, ckpt, Some(head_hash))?;
            if ckpt.head_hash != head_hash {
                // The log may have been folded while the tree stood on
                // another branch than the head's: the archive reaches it.
                if self.archived_file_checkpoint(head)?.is_some() {
                    return self.restore_file_mode_from_archive(head, &live, cursor);
                }
                return Err(NodeStateError::SnapshotMismatch {
                    snapshot_number: ckpt.head_number,
                    snapshot_hash: ckpt.head_hash,
                    head_number,
                    head_hash,
                });
            }
            let started = std::time::Instant::now();
            let forest = QmdbForest::from_entry_file(&ckpt, &entry_path)?;
            self.check_restored_root((ckpt.head_number, ckpt.head_hash), forest.root())?;
            *cursor = PersistCursor {
                head: ckpt.head_hash,
                next_slot: ckpt.next_slot,
                log_len,
                checkpoint_len,
                compacting: false,
                sealed: None,
            };
            info!(
                target: "n42.qmdb",
                block = head_number, %head_hash, slots = ckpt.next_slot, log_bytes = log_len, sealed,
                rebuild_ms = started.elapsed().as_millis() as u64,
                "restored the QMDB forest from the entry file",
            );
            if let Some(sealed_head) = sealed_head {
                self.spawn_compaction(cursor, sealed_head);
            }
            return Ok(forest);
        }
        // No file-mode checkpoint: a version-1 one, or genesis.
        let v1_path = self.snapshot_path();
        let forest = match read_snapshot(&v1_path)? {
            Some(snapshot) => {
                let (snapshot, _) = replay_delta_log(&log_path, snapshot, Some(head_hash))?;
                if snapshot.head_hash != head_hash {
                    return Err(NodeStateError::SnapshotMismatch {
                        snapshot_number: snapshot.head_number,
                        snapshot_hash: snapshot.head_hash,
                        head_number,
                        head_hash,
                    });
                }
                info!(target: "n42.qmdb", block = head_number, %head_hash, "migrating a version-1 QMDB checkpoint to the entry file");
                let forest = QmdbForest::from_snapshot(&snapshot)?;
                self.check_restored_root((snapshot.head_number, snapshot.head_hash), forest.root())?;
                forest
            }
            None if head_number == 0 => {
                let chain = &self.inner.chain;
                let forest = QmdbForest::genesis(head_hash, &changes_from_alloc(&chain.genesis.alloc))?;
                let header_root = chain.genesis_header.state_root;
                if forest.root() != header_root {
                    return Err(NodeStateError::GenesisRootMismatch { computed: forest.root(), header: header_root });
                }
                info!(target: "n42.qmdb", root = %forest.root(), "seeded the QMDB forest from the genesis alloc");
                forest
            }
            None => return Err(NodeStateError::NoSnapshot { path: ckpt_path, head_number }),
        };
        let forest = self.adopt_entry_file(forest, cursor)?;
        // The version-1 checkpoint and whatever log there was are folded into
        // the entry file and the new checkpoint; a delta the file already
        // covers would be refused as standing on the wrong cursor.
        remove_file_logged(&v1_path);
        Ok(forest)
    }

    /// Moves a heap forest's entries into the entry file, writes the
    /// file-mode checkpoint for its head and starts a fresh log; the cursor
    /// describes the result.
    fn adopt_entry_file(&self, forest: QmdbForest, cursor: &mut PersistCursor) -> Result<QmdbForest, NodeStateError> {
        let forest = forest.with_entry_file(&self.entry_file_path())?;
        self.adopt_filed_forest(forest, cursor)
    }

    /// [`Self::adopt_entry_file`] for a forest whose entries are already in
    /// this node's entry file (a streamed import).
    fn adopt_filed_forest(&self, mut forest: QmdbForest, cursor: &mut PersistCursor) -> Result<QmdbForest, NodeStateError> {
        let entry_path = self.entry_file_path();
        let started = std::time::Instant::now();
        forest.sync_entries()?;
        let ckpt = forest.checkpoint()?;
        forest.forget_changes();
        let checkpoint_len = write_ckpt(&self.ckpt_path(), &ckpt, &mut CompactPhases::default())?;
        // The head's root is known good here (checked against the genesis
        // header, a restored record or a trusted header), so a restart at
        // this checkpoint is checked too.
        self.record_head_roots(&[(ckpt.head_number, ckpt.head_hash, Some(forest.root()))]);
        remove_file_logged(self.delta_log_path());
        remove_file_logged(self.sealed_log_path());
        *cursor = PersistCursor {
            head: ckpt.head_hash,
            next_slot: ckpt.next_slot,
            log_len: 0,
            checkpoint_len,
            compacting: false,
            sealed: None,
        };
        // Last: the checkpoint above names the groups that replaced them. A
        // failure costs the space only.
        let freed = forest.punch_superseded_entries().unwrap_or_else(|error| {
            warn!(target: "n42.qmdb", %error, "could not free the entry records the import replaced");
            0
        });
        info!(
            target: "n42.qmdb",
            path = %entry_path.display(), slots = ckpt.next_slot, freed,
            total_ms = started.elapsed().as_millis() as u64,
            "moved the QMDB entries into the entry file",
        );
        Ok(forest)
    }

    /// The forest as the node's configuration wants it: the record
    /// retention (the entry file is handled by the initialisers).
    fn configured(&self, forest: QmdbForest) -> Result<QmdbForest, NodeStateError> {
        Ok(self.with_test_mislabel(self.with_persist_check(with_configured_retention(forest))))
    }

    /// A portable snapshot's head and root against the header the caller
    /// trusts, refused by name.
    fn check_portable_head_and_root(
        at: (u64, B256),
        root: B256,
        expected_head: (u64, B256),
        expected_root: B256,
    ) -> Result<(), NodeStateError> {
        if at != expected_head {
            return Err(NodeStateError::Portable(format!(
                "snapshot is at block {} {:?}, the header at {} {:?}",
                at.0, at.1, expected_head.0, expected_head.1
            )));
        }
        if root != expected_root {
            return Err(NodeStateError::Portable(format!(
                "snapshot root {root:?} is not the header's state root {expected_root:?}"
            )));
        }
        Ok(())
    }

    /// Restores the forest from a cross-client portable snapshot — gov5's
    /// `n42-qmdb-export` output, or this node's own [`Self::portable_export`]
    /// — for a database being initialised at the snapshot's block rather than
    /// at genesis. The snapshot is authenticated, bound to `(chain_id,
    /// genesis_hash)`, must be at `expected_head`, and its root must equal
    /// `expected_root`, the state root of the header the caller trusts.
    /// Persisted at once so the node's next start finds it under that head.
    pub fn initialize_from_portable(
        &self,
        portable: &[u8],
        chain_id: u64,
        genesis_hash: B256,
        expected_head: (u64, B256),
        expected_root: B256,
    ) -> Result<(), NodeStateError> {
        use n42_twig_core::qmdb_compat::QmdbPortableTree;
        // Either layout (`docs/QMDB_COMPACTION_DESIGN.md` section 6): a v2
        // tombstone becomes a hash-only slot of the rebuilt tree. The stream
        // is authenticated first with bounded memory (chain, genesis, head
        // and root), so a malformed snapshot is refused before `decode`
        // expands its dead twigs into placeholder slots.
        let verified =
            n42_twig_core::qmdb_compat::verify_portable_stream(portable, chain_id, &genesis_hash.0)
                .map_err(|e| NodeStateError::Portable(e.to_string()))?;
        Self::check_portable_head_and_root(
            (verified.block_number, B256::from(verified.block_hash)),
            B256::from(verified.root),
            expected_head,
            expected_root,
        )?;
        let (_, snapshot) =
            QmdbPortableTree::decode(portable).map_err(|e| NodeStateError::Portable(e.to_string()))?;
        let tree = snapshot
            .verify_and_build(chain_id, &genesis_hash.0)
            .map_err(|e| NodeStateError::Portable(e.to_string()))?;
        // The rebuilt tree must say what the stream did.
        let root = B256::from(tree.root());
        Self::check_portable_head_and_root(
            (snapshot.block_number, B256::from(snapshot.block_hash)),
            root,
            expected_head,
            expected_root,
        )?;
        if !self.inner.entry_file && tree.has_hash_only_slots() {
            // The heap checkpoint's layout has no hash-only slot (it would
            // lose the hash): only the entry file holds one.
            return Err(NodeStateError::Portable(
                "the snapshot has tombstoned slots (a v2 export of a compacted tree), which only a node with the \
                 QMDB entry file can hold"
                    .to_owned(),
            ));
        }
        let mut forest = QmdbForest::from_tree(expected_head.0, expected_head.1, tree);
        let mut cursor = self.cursor();
        self.record_import(expected_head, root)?;
        if self.inner.entry_file {
            let forest = self.adopt_entry_file(forest, &mut cursor)?;
            info!(target: "n42.qmdb", block = expected_head.0, head = %expected_head.1, %root, "restored the QMDB forest from a portable snapshot");
            *self.lock_as("initialize_from_portable") = Some(self.configured(forest)?);
            return Ok(());
        }
        let snapshot = forest.snapshot()?;
        let checkpoint_len = write_snapshot(&self.snapshot_path(), &snapshot, &mut CompactPhases::default())?;
        // Any log left in this datadir describes a different chain of states.
        // Its first delta would be refused for standing on the wrong cursor,
        // which is safe but reads as corruption; removing it is the truth.
        remove_file_logged(self.delta_log_path());
        remove_file_logged(self.sealed_log_path());
        *cursor = PersistCursor {
            head: snapshot.head_hash,
            next_slot: snapshot.tree.next_slot,
            log_len: 0,
            checkpoint_len,
            compacting: false,
            sealed: None,
        };
        info!(target: "n42.qmdb", block = expected_head.0, head = %expected_head.1, %root, "restored the QMDB forest from a portable snapshot");
        *self.lock_as("initialize_from_portable#2") = Some(self.configured(forest)?);
        Ok(())
    }

    /// Adopts a tree a streaming import built straight into this node's
    /// entry file ([`n42_twig_core::qmdb_compat::import_portable_stream`] at
    /// [`Self::entry_file_path`]) as the forest at `head`, after checking its
    /// root against `expected_root`, the state root of the header the caller
    /// trusts: what [`Self::initialize_from_portable`] does with a decoded
    /// snapshot, without holding the file. Persisted at once.
    pub fn initialize_from_imported_tree(
        &self,
        tree: n42_twig_core::qmdb_compat::QmdbCompatTree,
        head: (u64, B256),
        expected_root: B256,
    ) -> Result<(), NodeStateError> {
        if !self.inner.entry_file {
            return Err(NodeStateError::Portable("a streamed import needs the QMDB entry file".to_owned()));
        }
        let path = self.entry_file_path();
        if tree.entry_file() != Some(path.as_path()) {
            return Err(NodeStateError::Portable(format!(
                "the imported tree's entries are not in this node's entry file {}",
                path.display()
            )));
        }
        let root = B256::from(tree.root());
        Self::check_portable_head_and_root(head, root, head, expected_root)?;
        let forest = QmdbForest::from_tree(head.0, head.1, tree);
        let mut cursor = self.cursor();
        self.record_import(head, root)?;
        let forest = self.adopt_filed_forest(forest, &mut cursor)?;
        info!(target: "n42.qmdb", block = head.0, head = %head.1, %root, "restored the QMDB forest from a streamed portable snapshot");
        *self.lock_as("initialize_from_imported_tree") = Some(self.configured(forest)?);
        Ok(())
    }

    /// The persisted forest as a cross-client portable snapshot, for another
    /// node to start from: v1 when every slot keeps its payload, the v2
    /// tombstone layout when compacted twigs dropped some
    /// ([`Self::portable_export_as`] with no format). Reads the snapshot
    /// file; the node need not be running.
    pub fn portable_export(&self, chain_id: u64, genesis_hash: B256) -> Result<Vec<u8>, NodeStateError> {
        self.portable_export_as(chain_id, genesis_hash, None)
    }

    /// [`Self::portable_export`] in `format`, or (`None`) v1 unless a slot
    /// keeps only its leaf hash, then v2. v1 of a compacted tree is refused
    /// ([`NodeStateError::PortableCompacted`]). v2 is the canonical tombstone
    /// layout: every dead slot a tombstone (kind 2), every full twig without
    /// a live slot one kind-3 record, so a tree exports to the same bytes on
    /// either client however much of it is compacted
    /// (`docs/QMDB_COMPACTION_DESIGN.md` section 6).
    pub fn portable_export_as(
        &self,
        chain_id: u64,
        genesis_hash: B256,
        format: Option<n42_twig_core::qmdb_compat::PortableFormat>,
    ) -> Result<Vec<u8>, NodeStateError> {
        use n42_twig_core::qmdb_compat::{PortableFormat, QmdbPortableTree};
        let ckpt_path = self.ckpt_path();
        let snapshot = if let Some(ckpt) = read_ckpt(&ckpt_path)? {
            // File mode: the checkpoint plus the logs say where the head is
            // and which slots are live; the entries come from the file.
            let (ckpt, _) = replay_delta_log(&self.sealed_log_path(), ckpt, None)?;
            let (ckpt, _) = replay_delta_log(&self.delta_log_path(), ckpt, None)?;
            let mut forest = QmdbForest::from_entry_file(&ckpt, &self.entry_file_path())?;
            forest.snapshot()?
        } else {
            let path = self.snapshot_path();
            let checkpoint =
                read_snapshot(&path)?.ok_or(NodeStateError::NoSnapshot { path, head_number: 0 })?;
            // The checkpoint alone is not the persisted head: the deltas written
            // since it are the rest of the story, and an export taken without them
            // would be a state some blocks behind the one it claims to be at.
            let (snapshot, _) = replay_delta_log(&self.delta_log_path(), checkpoint, None)?;
            snapshot
        };
        let hash_only = snapshot.tree.first_hash_only_slot();
        let format = format.unwrap_or_else(|| if hash_only.is_some() { PortableFormat::V2 } else { PortableFormat::V1 });
        if let (PortableFormat::V1, Some(slot)) = (format, hash_only) {
            return Err(NodeStateError::PortableCompacted { slot });
        }
        let root = QmdbForest::from_snapshot(&snapshot)?.root();
        let portable = QmdbPortableTree {
            chain_id,
            genesis_hash: genesis_hash.0,
            block_number: snapshot.head_number,
            block_hash: snapshot.head_hash.0,
            root: root.0,
            slots: snapshot.tree,
        };
        portable.encode(format).map_err(|e| NodeStateError::Portable(e.to_string()))
    }

    /// Whether [`Self::initialize`] has run.
    pub fn is_initialized(&self) -> bool {
        self.lock_as("is_initialized").is_some()
    }

    /// Computes the tree a block would have on `parent`, for a producer that
    /// will learn the block's hash only after sealing the root into it.
    pub fn compute(&self, parent: B256, changes: &BlockChanges) -> Result<PreparedBlock, NodeStateError> {
        self.with_forest("compute", |forest| forest.compute(parent, changes))
    }

    /// [`Self::compute`] for a block being built: with
    /// [`Self::set_refuse_stale_builds`] a parent below the canonical head is
    /// refused before the tree moves ([`StateError::StaleBuildParent`]).
    pub fn compute_build(&self, parent: B256, changes: &BlockChanges) -> Result<PreparedBlock, NodeStateError> {
        self.with_forest("compute", |forest| {
            self.check_build_parent(forest, &parent)?;
            forest.compute(parent, changes)
        })
    }

    /// [`Self::compute`] from leaf operations already built
    /// (`sorted_operations_from_execution`), for a block being built: a
    /// stale parent is refused as in [`Self::compute_build`].
    pub fn compute_operations(&self, parent: B256, ops: impl Into<QmdbOps>) -> Result<PreparedBlock, NodeStateError> {
        self.compute_operations_with_leaves(parent, ops, None)
    }

    /// [`Self::compute_operations`] with the operations' leaf hashes already
    /// computed by the caller (`LeafHashes::of` on the sorted operations,
    /// before the parent was filed: `N42_ROOT_OPS_BEFORE_GATE`). Used on the
    /// leased path (`N42_QMDB_COMPUTE_OFFLOCK`) in place of the hashes it
    /// would compute before the lease; ignored on the locked path. The root
    /// is the same either way: hashes that do not belong to `ops` are not used.
    pub fn compute_operations_with_leaves(
        &self,
        parent: B256,
        ops: impl Into<QmdbOps>,
        pre_leaves: Option<n42_twig_core::qmdb_compat::LeafHashes>,
    ) -> Result<PreparedBlock, NodeStateError> {
        self.compute_operations_on_pool(parent, ops, pre_leaves, None)
    }

    /// [`Self::compute_operations_with_leaves`] with the tree's apply run on
    /// `apply_pool` (`N42_LEADER_ROOT_POOL`); `None` runs it on the calling
    /// thread, which hands its parallel work to the pool it is on. Only the
    /// apply runs there: the lock, the wait for a leased tree and the filing
    /// stay on the calling thread. The whole call must never be run on such a
    /// pool (`pool.install(|| compute_operations_with_leaves(..))`): a worker
    /// waiting in the leased apply's join runs whatever the pool was handed
    /// meanwhile, and a sibling root's call run there waits for the tree under
    /// the very apply that would return it -- the lease never comes back.
    pub fn compute_operations_on_pool(
        &self,
        parent: B256,
        ops: impl Into<QmdbOps>,
        pre_leaves: Option<n42_twig_core::qmdb_compat::LeafHashes>,
        apply_pool: Option<&rayon::ThreadPool>,
    ) -> Result<PreparedBlock, NodeStateError> {
        let ops = ops.into();
        if self.compute_offlock() {
            return self.with_leased_root(
                "compute_operations",
                parent,
                parent,
                ops,
                pre_leaves,
                apply_pool,
                None,
                |forest| self.check_build_parent(forest, &parent).err().map(Err),
                |_, prepared| Ok(Ok(prepared)),
            )?
            .map_err(NodeStateError::from);
        }
        self.with_forest_root("compute_operations", parent, |forest| {
            self.check_build_parent(forest, &parent)?;
            on_apply_pool(apply_pool, || forest.compute_operations(parent, ops)).map(|prepared| (prepared, Some(0)))
        })
    }

    /// [`Self::validate_block`] from leaf operations already built.
    pub fn validate_block_operations(
        &self,
        parent: B256,
        block_hash: B256,
        number: u64,
        ops: impl Into<QmdbOps>,
        header_root: B256,
    ) -> Result<B256, NodeStateError> {
        self.validate_block_operations_for(parent, block_hash, number, ops.into(), header_root, None)
    }

    /// [`Self::validate_block_operations`], for the run `run` when there is one.
    fn validate_block_operations_for(
        &self,
        parent: B256,
        block_hash: B256,
        number: u64,
        ops: QmdbOps,
        header_root: B256,
        run: Option<u64>,
    ) -> Result<B256, NodeStateError> {
        if self.compute_offlock() {
            return self.with_leased_root(
                "validate_block_operations",
                block_hash,
                parent,
                ops,
                None,
                None,
                run,
                |forest| forest.root_for(&block_hash, run),
                |forest, prepared| {
                    let root = prepared.root;
                    if root == header_root {
                        forest.insert_for(block_hash, number, prepared, run)?;
                    } else {
                        warn!(
                            target: "n42.qmdb",
                            %block_hash, number, computed = %root, header = %header_root,
                            "block's state root does not match its QMDB root",
                        );
                    }
                    Ok(root)
                },
            );
        }
        self.with_forest_root("validate_block_operations", block_hash, |forest| {
            if let Some(root) = forest.root_for(&block_hash, run) {
                return Ok((root, None));
            }
            let prepared = forest.compute_operations_for(parent, ops, run)?;
            let root = prepared.root;
            let filed = std::time::Instant::now();
            if root == header_root {
                forest.insert_for(block_hash, number, prepared, run)?;
            } else {
                warn!(
                    target: "n42.qmdb",
                    %block_hash, number, computed = %root, header = %header_root,
                    "block's state root does not match its QMDB root",
                );
            }
            Ok((root, Some(filed.elapsed().as_micros() as u64)))
        })
    }

    /// Files a producer's computed tree under the block it turned out to be.
    pub fn insert(&self, block_hash: B256, number: u64, prepared: PreparedBlock) -> Result<(), NodeStateError> {
        self.with_forest("insert", |forest| forest.insert_for(block_hash, number, prepared, None))
    }

    /// Computes a block's root and files its tree whatever its header says:
    /// under deferred execution the header carries the *parent's* root, and
    /// this block's own root is checked by its child. Returns the root (the
    /// held one for a block already filed, when this execution agrees with it;
    /// another root is [`StateError::OtherRoot`]).
    pub fn insert_block_operations(
        &self,
        parent: B256,
        block_hash: B256,
        number: u64,
        ops: impl Into<QmdbOps>,
    ) -> Result<B256, NodeStateError> {
        self.insert_block_operations_for(parent, block_hash, number, ops.into(), None)
    }

    /// [`Self::insert_block_operations`], for the run `run` when there is one.
    fn insert_block_operations_for(
        &self,
        parent: B256,
        block_hash: B256,
        number: u64,
        mut ops: QmdbOps,
        run: Option<u64>,
    ) -> Result<B256, NodeStateError> {
        let filed = self.with_forest("filed", |forest| Ok(forest.filed(&block_hash).map(|filed| (filed, forest.is_unchecked_for(&block_hash, run)))))?;
        #[cfg(test)]
        self.run_after_look();
        if let Some(((root, held_parent, held_ops), unchecked)) = filed {
            // Compared with no lock held. Equal operations on the same parent
            // give the same root; others may too, so only then is it computed.
            if !ops.is_sorted() {
                ops.sort();
            }
            let same = held_parent == parent && *held_ops == ops;
            if same && !unchecked {
                return Ok(root);
            }
            if same && let Some(root) = self.with_forest("filed", |forest| Ok(forest.take_over(&block_hash, &held_ops, run)))? {
                return Ok(root);
            }
            // What only another run has filed is no answer, whatever becomes
            // of the computation: the block goes the way of one not held, and
            // the filing compares the roots.
            if !unchecked {
                return self.with_forest("refile", |forest| {
                    // A block at or below the canonical head is not computed
                    // again (the tree would leave the head), nor one whose parent
                    // is not held (a restored head's, unless it was filed).
                    let prepared = match forest.check_build_parent(&parent).and_then(|()| forest.compute_operations_for(parent, ops, run)) {
                        Ok(prepared) => prepared,
                        Err(StateError::UnknownParent(_)) => return Ok(root),
                        Err(StateError::StaleBuildParent { .. }) => {
                            warn!(
                                target: "n42.qmdb",
                                %block_hash, number, held = %root,
                                "a canonical block was executed again to other leaf operations; its filed root is kept",
                            );
                            return Ok(root);
                        }
                        Err(err) => return Err(err),
                    };
                    let offered = prepared.root;
                    forest.insert_for(block_hash, number, prepared, run)?;
                    Ok(offered)
                });
            }
        }
        if self.compute_offlock() {
            return self.with_leased_root(
                "insert_block_operations",
                block_hash,
                parent,
                ops,
                None,
                None,
                run,
                |forest| forest.root_for(&block_hash, run),
                |forest, prepared| {
                    let root = prepared.root;
                    forest.insert_for(block_hash, number, prepared, run)?;
                    Ok(root)
                },
            );
        }
        self.with_forest_root("insert_block_operations", block_hash, |forest| {
            if let Some(root) = forest.root_for(&block_hash, run) {
                return Ok((root, None));
            }
            let prepared = forest.compute_operations_for(parent, ops, run)?;
            let root = prepared.root;
            let filed = std::time::Instant::now();
            forest.insert_for(block_hash, number, prepared, run)?;
            Ok((root, Some(filed.elapsed().as_micros() as u64)))
        })
    }

    /// Computes a validated block's root and files its tree if the header agrees.
    ///
    /// Returns the computed root either way — the validator compares it to the
    /// header and is the one that declares the block invalid — but only a block
    /// whose header matches gets a tree. Filing an invalid block's tree would
    /// let a later block build on state consensus never accepted.
    pub fn validate_block(
        &self,
        parent: B256,
        block_hash: B256,
        number: u64,
        changes: &BlockChanges,
        header_root: B256,
    ) -> Result<B256, NodeStateError> {
        self.with_forest("validate_block", |forest| {
            if let Some(root) = forest.root_for(&block_hash, None) {
                return Ok(root);
            }
            let prepared = forest.compute(parent, changes)?;
            let root = prepared.root;
            if root == header_root {
                forest.insert_for(block_hash, number, prepared, None)?;
            } else {
                warn!(
                    target: "n42.qmdb",
                    %block_hash, number, computed = %root, header = %header_root,
                    "block's state root does not match its QMDB root",
                );
            }
            Ok(root)
        })
    }

    /// The root after `block_hash`, if its tree is held.
    /// Files a computed block under the hash consensus sealed it with. See
    /// `QmdbForest::rename`.
    pub fn rename(&self, from: B256, to: B256) -> Result<(), NodeStateError> {
        self.with_forest("rename", |forest| forest.rename(from, to))
    }

    /// Starts filing for a run of blocks that is taken back as a whole when it
    /// is refused ([`FilingRun`]).
    pub fn filing_run(&self) -> FilingRun<'_> {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        FilingRun { state: self, id: NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed), kept: false.into() }
    }

    /// The root of a block the forest holds, if it does. A miss tries the
    /// failed deferred renames kept as aliases first (`drain_renames`), so a
    /// sealed hash whose rename failed resolves once its block is filed.
    /// `None` too for a block only an unfinished [`FilingRun`] has filed.
    pub fn root_of(&self, block_hash: &B256) -> Option<B256> {
        let mut guard = self.lock_as("root_of");
        let forest = guard.as_mut()?;
        if let Some(root) = forest.root_for(block_hash, None) {
            return Some(root);
        }
        if self.inner.rename_alias_count.load(std::sync::atomic::Ordering::Acquire) == 0 {
            return None;
        }
        self.retry_rename_aliases(forest);
        forest.root_for(block_hash, None)
    }

    /// Whether `block_hash` is held as an unfinished [`FilingRun`]'s alone.
    pub fn is_filed_by_run_only(&self, block_hash: &B256) -> bool {
        self.lock_as("root_of").as_ref().is_some_and(|forest| forest.is_unchecked_for(block_hash, None))
    }

    /// The canonical head the forest stands at.
    pub fn head(&self) -> Option<(u64, B256)> {
        self.lock_as("head").as_ref().map(QmdbForest::head)
    }

    /// Advances the canonical head and persists its tree.
    ///
    /// A head the forest does not hold is an error rather than a silent gap: it
    /// means a block reached the canonical chain without passing through this
    /// node's validation, and the forest can no longer compute the next root.
    pub fn on_canonical(&self, block_hash: B256) -> Result<(), NodeStateError> {
        // `N42_QMDB_CANONICAL_DEFER`: with the persistence cursor free and
        // the tree here, the head is persisted now, as without the switch.
        // With the tree leased out, or the cursor held by the catch-up, the
        // head is recorded in place and the catch-up woken.
        let held = if self.canonical_defer() && self.inner.logged.load(std::sync::atomic::Ordering::Acquire) {
            let cursor = match self.inner.persist.try_lock() {
                Ok(cursor) => Some(cursor),
                Err(std::sync::TryLockError::Poisoned(poisoned)) => Some(poisoned.into_inner()),
                Err(std::sync::TryLockError::WouldBlock) => None,
            };
            if self.defer_canonical(block_hash, cursor.is_none())? {
                drop(cursor);
                self.wake_catch_up();
                return Ok(());
            }
            cursor
        } else {
            None
        };
        let mut cursor = match held {
            Some(cursor) => cursor,
            None => self.cursor(),
        };
        let persisted = self.persist_canonical(Some(block_hash), &mut cursor);
        if persisted.is_ok() && cursor.checkpoint_len != 0 {
            self.inner.logged.store(true, std::sync::atomic::Ordering::Release);
        }
        persisted
    }

    /// Persists the canonical head the forest stands at, if the log is not
    /// there yet: the catch-up of `N42_QMDB_CANONICAL_DEFER` (its thread
    /// calls this after every recorded head), and what a caller that wants
    /// the log settled -- a test, a shutdown -- calls. Waits for a leased
    /// tree; the head is read under each hold, so a head recorded meanwhile
    /// is never moved back.
    pub fn settle_canonical(&self) -> Result<(), NodeStateError> {
        let mut cursor = self.cursor();
        let Some((_, head)) = self.head() else { return Ok(()) };
        if cursor.head == head && cursor.checkpoint_len != 0 {
            return Ok(());
        }
        self.persist_canonical(None, &mut cursor)
    }

    /// Makes the delta log durable through block `(number, hash)` before the
    /// database commits it: the persistence hook's ordering guarantee (the
    /// log is never behind the database, so a crash anywhere leaves a
    /// datadir that restarts). Once the forest's canonical head has reached
    /// the block (its number is past it, or it is the block), the log is
    /// settled to that head ([`Self::settle_canonical`]) and this returns.
    /// Until then -- the canonical notification for the block has not been
    /// followed yet -- or while settling fails, it polls (1 ms, growing to
    /// 10 ms) until `wait` has passed, then refuses with
    /// [`NodeStateError::PersistUnsettled`]. A zero `wait` tries once.
    pub fn settle_through(&self, number: u64, hash: B256, wait: std::time::Duration) -> Result<(), NodeStateError> {
        let started = std::time::Instant::now();
        let mut pause = std::time::Duration::from_millis(1);
        loop {
            let head = self.head();
            let reason = match head {
                None => return Err(NodeStateError::Uninitialised),
                Some((head_number, head_hash)) if head_number > number || (head_number == number && head_hash == hash) => {
                    // A head past the block settles it only if the block is
                    // on its chain: a sibling is not in the log (audit
                    // 2026-10 round 2, R2-Q2). Records that no longer reach
                    // back that far cannot say; then the height decides, as
                    // before.
                    let off_chain = head_number > number
                        && self.with_forest("settle_through", |forest| Ok(forest.canonical_at(number, hash)))? == Some(false);
                    if off_chain {
                        format!("block {number} ({hash}) is not on the forest's canonical chain, at block {head_number} ({head_hash})")
                    } else {
                        match self.settle_canonical() {
                            Ok(()) => {
                                // Once per persistence batch, off the block path:
                                // the roots this batch recorded survive a power
                                // cut, so the restart after one is checked.
                                if let Err(error) = HeadRoots::sync(&self.head_roots_path()) {
                                    warn!(target: "n42.qmdb", %error, "could not sync the persisted QMDB heads' roots; a restart after a power cut may go unchecked");
                                } else {
                                    self.settle_import((head_number, head_hash));
                                }
                                return Ok(());
                            }
                            Err(error @ (NodeStateError::Poisoned(_) | NodeStateError::Uninitialised)) => return Err(error),
                            Err(error) => error.to_string(),
                        }
                    }
                }
                Some((head_number, head_hash)) => format!(
                    "the forest's canonical head is block {head_number} ({head_hash}); the canonical \
                     notification for the block has not been followed"
                ),
            };
            let waited = started.elapsed();
            if waited >= wait {
                return Err(NodeStateError::PersistUnsettled {
                    number,
                    hash,
                    waited_ms: waited.as_millis() as u64,
                    forest_head: head.map(|(n, _)| n),
                    reason,
                });
            }
            std::thread::sleep(pause.min(wait - waited));
            pause = (pause * 2).min(std::time::Duration::from_millis(10));
        }
    }

    /// Whether an [`Self::on_canonical`] error for `block_hash` means the
    /// log can no longer follow the chain (`N42_QMDB_CANONICAL_FATAL`), as
    /// opposed to a condition the next canonical head already retries.
    ///
    /// Fatal: a poisoned forest (no root is computed again until a restart);
    /// an uninitialised one (the follower runs only after initialisation);
    /// a refusal by the trees (`State`: a head the forest does not hold, or
    /// any refused move of the canonical head), except an entry-file I/O
    /// error and an unknown block that a kept rename alias may still file
    /// under that hash. Not fatal: I/O on the log, checkpoint or frontier
    /// (`Io`, `Decode`, `RecoveryFrontier`), which leave the persistence
    /// cursor where it was so the next head appends again, and whose
    /// persistent form the persistence hook refuses
    /// ([`Self::settle_through`]).
    pub fn is_fatal_canonical_error(&self, error: &NodeStateError, block_hash: B256) -> bool {
        match error {
            NodeStateError::State(StateError::EntryFile(_)) => false,
            NodeStateError::State(StateError::UnknownBlock(unknown)) => {
                let aliases = self.inner.rename_aliases.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                !aliases.iter().any(|alias| alias.to == *unknown || alias.to == block_hash)
            }
            NodeStateError::Poisoned(_) | NodeStateError::Uninitialised | NodeStateError::State(_) => true,
            _ => false,
        }
    }

    /// Wakes the catch-up thread, starting it on first use. It holds the
    /// state weakly and ends with it.
    fn wake_catch_up(&self) {
        let sender = self.inner.catch_up.get_or_init(|| {
            let (sender, receiver) = std::sync::mpsc::sync_channel::<()>(1);
            let inner = Arc::downgrade(&self.inner);
            let spawned = std::thread::Builder::new().name("n42-qmdb-canon".into()).spawn(move || {
                while receiver.recv().is_ok() {
                    let Some(inner) = inner.upgrade() else { break };
                    if let Err(error) = (Self { inner }).settle_canonical() {
                        warn!(target: "n42.qmdb", %error, "the QMDB head's deferred persistence failed; the next head retries it");
                    }
                }
            });
            if let Err(error) = spawned {
                warn!(target: "n42.qmdb", %error, "no QMDB catch-up thread; deferred heads persist inline");
            }
            sender
        });
        match sender.try_send(()) {
            Ok(()) | Err(std::sync::mpsc::TrySendError::Full(())) => {}
            Err(std::sync::mpsc::TrySendError::Disconnected(())) => {
                if let Err(error) = self.settle_canonical() {
                    warn!(target: "n42.qmdb", %error, "the QMDB head's persistence failed; the next head retries it");
                }
            }
        }
    }

    /// [`Self::on_canonical`]'s persistence, with the persistence cursor
    /// held: of `target`, or (`None`, the catch-up) of the head the forest
    /// stands at, read under each hold.
    fn persist_canonical(&self, target: Option<B256>, cursor: &mut PersistCursor) -> Result<(), NodeStateError> {
        // No checkpoint to measure a delta against: write the tree once, and
        // the deltas that follow are measured against it. Initialisation
        // always leaves one now (the genesis seed writes it), so this is the
        // defensive path, not the first block's.
        if cursor.checkpoint_len == 0 {
            return self.checkpoint(target, cursor);
        }
        // The block's own delta from its parent, captured when it was
        // computed, when the persisted state is its parent (or an ancestor
        // whose every step is held): nothing here moves the tree, which may
        // stand at the next block's build by now. Otherwise -- a branch switch,
        // a restored forest, a block whose delta went by the other path -- the
        // difference is measured by standing the tree at the head as before.
        // The head's number comes back with the deltas: the reader-lag check
        // below needs it, and this is the lock it is already under. (The
        // checkpoint path above runs only for the first canonical block of a
        // fresh log, where the lag is zero.)
        // What falls out of the window is freed after the lock is let go and
        // off this thread (`release_off_lock`): after a persistence batch it
        // is the whole batch, and freed under the lock it held every build's
        // and import's QMDB root for up to a second (BREAKTHROUGH_DESIGN 10.38).
        //
        // The move bookkeeping describes changes since the last measured
        // delta; what the taken deltas carry is forgotten in the same hold,
        // so any move after it -- the next build, on any parent -- records
        // itself afresh and is kept (audit 2026-10 D-5), and nothing that
        // predates these deltas outlives them (round 2, R2-R4: counting
        // moves between two holds kept the whole batch's bookkeeping whenever
        // a build finished in between). If the append fails, `remeasure` puts
        // the deltas back.
        let (block_hash, number, ready, released) = self.with_forest("on_canonical", |forest| {
            let block_hash = target.unwrap_or_else(|| forest.head().1);
            let released = forest.set_canonical_releasing(block_hash)?;
            let ready = forest.take_block_deltas(cursor.head, cursor.next_slot, block_hash).map(|deltas| {
                let roots: Vec<(u64, B256, Option<B256>)> =
                    deltas.iter().map(|delta| (delta.head_number, delta.head_hash, forest.root_of(&delta.head_hash))).collect();
                (deltas, roots)
            });
            if ready.is_some() {
                forest.forget_persisted_changes(block_hash);
            }
            Ok((block_hash, forest.head().0, ready, released))
        })?;
        release_off_lock(number, released);
        #[cfg(test)]
        if let Some(hook) = BETWEEN_PERSIST_HOLDS.with(|slot| slot.borrow_mut().take()) {
            hook();
        }
        // The catch-up's head may be behind one recorded since; that one
        // already set the number.
        if target.is_some() {
            self.inner.canonical_number.store(number, std::sync::atomic::Ordering::Relaxed);
            self.note_reader_lag();
        }
        if let Some((deltas, roots)) = ready {
            // What fails to reach the log goes back into the bookkeeping: the
            // retry finds the deltas gone and measures from it instead.
            let mut logged = 0;
            let appended = self.sync_entries_if_file().and_then(|()| {
                for delta in &deltas {
                    cursor.log_len = append_delta(&self.delta_log_path(), cursor.log_len, delta)?;
                    cursor.next_slot = delta.next_slot;
                    self.inner.entry_compaction.note_logged(delta.head_number, delta.next_slot);
                    cursor.head = delta.head_hash;
                    logged += 1;
                    debug!(
                        target: "n42.qmdb",
                        block = delta.head_number, block_hash = %delta.head_hash,
                        appended = delta.appended.len(), changed = delta.changed.len(),
                        "persisted a QMDB block from its own delta",
                    );
                }
                Ok(())
            });
            if let Err(error) = appended {
                // Back into the bookkeeping, for a retry on another branch,
                // and back into their records, for one on this branch (R3-G1).
                let unlogged: Vec<_> = deltas.into_iter().skip(logged).collect();
                self.with_forest("on_canonical#remeasure", |forest| {
                    forest.remeasure(&unlogged);
                    forest.restore_deltas(unlogged);
                    Ok(())
                })?;
                return Err(error);
            }
            cursor.head = block_hash;
            self.record_head_roots(&roots);
            if let Some(history) = self.inner.history.get() {
                history.record(&deltas);
            }
            if checkpoint_due(cursor) {
                return self.rewrite_checkpoint(target.map(|_| block_hash), cursor);
            }
            return Ok(());
        }
        let (delta, root, released) = self.with_forest("on_canonical#3", |forest| {
            let released = forest.set_canonical_releasing(target.unwrap_or_else(|| forest.head().1))?;
            let delta = forest.delta_since(cursor.next_slot)?;
            let root = forest.root_of(&delta.head_hash);
            Ok((delta, root, released))
        })?;
        release_off_lock(number, released);
        // Rewriting the checkpoint costs the whole state, so it is worth doing
        // only once the log it replaces has grown to the same size. That bounds
        // what a restart has to replay, bounds the disk to twice the state, and
        // leaves the per-block cost at the size of the block.
        //
        // The measured delta is appended first either way: the compaction
        // folds the log as it stands, and the synchronous checkpoint's
        // snapshot covers it too (the log is then emptied).
        let written = match self
            .sync_entries_if_file()
            .and_then(|()| append_delta(&self.delta_log_path(), cursor.log_len, &delta))
        {
            Ok(written) => written,
            Err(error) => {
                self.with_forest("on_canonical#remeasure", |forest| {
                    forest.remeasure(core::slice::from_ref(&delta));
                    Ok(())
                })?;
                return Err(error);
            }
        };
        let block_hash = delta.head_hash;
        cursor.head = block_hash;
        cursor.next_slot = delta.next_slot;
        cursor.log_len = written;
        self.inner.entry_compaction.note_logged(delta.head_number, delta.next_slot);
        self.record_head_roots(&[(delta.head_number, block_hash, root)]);
        if let Some(history) = self.inner.history.get() {
            history.record(core::slice::from_ref(&delta));
        }
        debug!(
            target: "n42.qmdb",
            block = delta.head_number, %block_hash,
            appended = delta.appended.len(), changed = delta.changed.len(),
            "persisted the QMDB head as a delta",
        );
        if checkpoint_due(cursor) {
            return self.rewrite_checkpoint(target.map(|_| block_hash), cursor);
        }
        Ok(())
    }

    /// [`Self::on_canonical`] without waiting (`N42_QMDB_CANONICAL_DEFER`),
    /// when the tree is leased out or (`cursor_busy`) the catch-up holds the
    /// persistence cursor -- otherwise `false` and the caller persists now:
    /// one short hold moves the head and cuts the records below the window
    /// ([`QmdbForest::set_canonical_in_place`]); with the tree leased out the
    /// twig trim is left to the lease's return, with it here it is done in
    /// the hold. The persistence (delta, entry sync, log append) is left to
    /// the catch-up thread. `false` (nothing done) when the head is off the
    /// tree's path (a branch switch: the caller takes the waiting path,
    /// whose `set_canonical_releasing` does any owed trim before it moves
    /// the tree).
    fn defer_canonical(&self, block_hash: B256, cursor_busy: bool) -> Result<bool, NodeStateError> {
        use std::sync::atomic::Ordering::Relaxed;
        let recorded = self.with_forest("on_canonical_defer", |forest| {
            if !cursor_busy && !forest.is_leased() {
                return Ok(None);
            }
            Ok(forest.set_canonical_in_place(block_hash)?.map(|released| (forest.head().0, released)))
        })?;
        let Some((number, released)) = recorded else { return Ok(false) };
        release_off_lock(number, released);
        self.inner.canonical_number.store(number, Relaxed);
        self.inner.deferred_canonicals.fetch_add(1, Relaxed);
        self.note_reader_lag();
        debug!(target: "n42.qmdb", block = number, %block_hash, "canonical head recorded without waiting; persistence left to the catch-up");
        Ok(true)
    }

    /// In file mode, the entry file's appends are made durable before the
    /// delta that names them is written: the write of the pending bytes
    /// under the forest lock (milliseconds), the fsync on a second handle
    /// outside it (tens of milliseconds, which under the lock stalled every
    /// block's build and import, loop126).
    fn sync_entries_if_file(&self) -> Result<(), NodeStateError> {
        if !self.inner.entry_file {
            return Ok(());
        }
        let handle = self.with_forest("sync_entries_if_file", |forest| forest.flush_entries_for_sync())?;
        if let Some(handle) = handle {
            handle.sync_data().map_err(|source| NodeStateError::Io { path: self.entry_file_path(), source })?;
        }
        Ok(())
    }

    /// Starts the entry compaction's thread (`crate::entry_compaction`): a
    /// round each time the database persists, or every second while ranges
    /// wait for the read view. It holds the state weakly and ends with it.
    fn spawn_entry_compaction(&self) {
        // One thread per state: a second initialisation (a rebuild, a
        // re-init) finds the first one running and leaves it be.
        let mut thread = self.inner.entry_compaction.thread.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if thread.is_some() {
            return;
        }
        let weak = Arc::downgrade(&self.inner);
        let schedule = Arc::clone(&self.inner.entry_compaction);
        let spawned = std::thread::Builder::new().name("n42-qmdb-entcompact".into()).spawn(move || {
            apply_compact_nice();
            loop {
                // Waits holding only the schedule, so a dropped state is
                // gone at once, its files closed, and the thread ends here.
                let woken = schedule.wait(std::time::Duration::from_secs(1));
                let Some(inner) = weak.upgrade() else { return };
                let state = Self { inner };
                let waiting = !schedule.pending.lock().unwrap_or_else(std::sync::PoisonError::into_inner).is_empty();
                if woken || waiting {
                    let budget = if woken { schedule.take_budget() } else { 0 };
                    if let Err(error) = state.compact_entries_round(budget) {
                        warn!(target: "n42.qmdb", %error, "an entry compaction round failed");
                    }
                }
            }
        });
        match spawned {
            Ok(handle) => {
                *thread = Some(handle);
                info!(target: "n42.qmdb", config = ?self.inner.entry_compaction.config(), "QMDB entry compaction is on");
            }
            Err(error) => warn!(target: "n42.qmdb", %error, "could not start the QMDB entry compaction thread"),
        }
    }

    /// One round of the entry compaction (`crate::entry_compaction`, steps
    /// 1-4) rewriting at most `max_twigs` twigs, with the configured dead
    /// fraction; the thread's body, and what a test calls instead.
    pub fn compact_entries_round(&self, max_twigs: usize) -> Result<crate::entry_compaction::EntryCompactRound, NodeStateError> {
        use crate::entry_compaction::{EntryCompactRound, PendingPunch};
        let schedule = &self.inner.entry_compaction;
        let mut round = EntryCompactRound { horizon: schedule.horizon(), ..Default::default() };
        if let Some(horizon) = round.horizon.filter(|_| max_twigs > 0 && self.inner.entry_file) {
            let fraction = schedule.config().dead_fraction;
            let (report, handle) = self.with_forest("entry_compact", |forest| {
                let report = forest.compact_twigs(horizon, fraction, max_twigs)?;
                let handle = if report.twigs > 0 { forest.relocated_sync_handle()? } else { None };
                Ok((report, handle))
            })?;
            if let Some(handle) = handle {
                handle.sync_data().map_err(|source| NodeStateError::Io { path: self.entry_file_path(), source })?;
            }
            if report.twigs > 0 {
                let moved = self
                    .inner
                    .read_view
                    .get()
                    .filter(|view| view.is_valid())
                    .map(|view| view.retarget(&report.moves));
                round.twigs = report.twigs;
                round.bytes_written = report.bytes_written;
                round.moves = report.moves.len();
                schedule.twigs.fetch_add(report.twigs as u64, std::sync::atomic::Ordering::Relaxed);
                schedule.written.fetch_add(report.bytes_written, std::sync::atomic::Ordering::Relaxed);
                schedule.pending.lock().unwrap_or_else(std::sync::PoisonError::into_inner).push_back(PendingPunch { moved, freed: report.freed });
            }
        }
        let ready: Vec<_> = {
            let mut pending = schedule.pending.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            let mut ready = Vec::new();
            while let Some(front) = pending.front() {
                let unreachable = match front.moved {
                    None => true,
                    Some(moved) => self.inner.read_view.get().is_none_or(|view| view.moved_unreachable(moved)),
                };
                if !unreachable {
                    break;
                }
                ready.extend(pending.pop_front().expect("a front").freed);
            }
            round.waiting = pending.iter().map(|punch| punch.freed.len()).sum();
            ready
        };
        if !ready.is_empty() {
            match self.with_forest("entry_punch", |forest| forest.punch_entries(&ready)) {
                Ok(bytes) => {
                    round.punched_ranges = ready.len();
                    round.punched_bytes = bytes;
                    schedule.punched.fetch_add(bytes, std::sync::atomic::Ordering::Relaxed);
                }
                // The ranges stay where they are, unpunched: nothing points at
                // them, so they cost disk and nothing else.
                Err(error) => warn!(target: "n42.qmdb", %error, ranges = ready.len(), "could not punch compacted entry ranges"),
            }
        }
        let rounds = schedule.rounds.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
        if round.twigs > 0 || round.punched_ranges > 0 {
            debug!(target: "n42.qmdb", ?round, rounds, "QMDB entry compaction round");
        }
        Ok(round)
    }

    /// Replaces the entry compaction's knobs (`N42_QMDB_COMPACT*` otherwise);
    /// `enabled` decides whether `initialize` starts its thread.
    pub fn set_entry_compact_config(&self, config: crate::entry_compaction::EntryCompactConfig) {
        self.inner.entry_compaction.set_config(config);
    }

    /// `(rounds, twigs rewritten, bytes written to entries.relocated, bytes
    /// punched)` since start.
    pub fn entry_compaction_totals(&self) -> (u64, u64, u64, u64) {
        use std::sync::atomic::Ordering::Relaxed;
        let schedule = &self.inner.entry_compaction;
        (schedule.rounds.load(Relaxed), schedule.twigs.load(Relaxed), schedule.written.load(Relaxed), schedule.punched.load(Relaxed))
    }

    /// The checkpoint, rewritten at `block_hash` = the log's head: from the
    /// files on a background thread (the default), or from the live forest
    /// on this one (`N42_QMDB_CHECKPOINT_SYNC=1`).
    fn rewrite_checkpoint(
        &self,
        block_hash: Option<B256>,
        cursor: &mut PersistCursor,
    ) -> Result<(), NodeStateError> {
        if cursor.compacting {
            // The previous compaction is still running; the log keeps growing
            // and the next head asks again. Checked before the synchronous
            // path too: a restart resumes a sealed segment's compaction in
            // either mode, and two writers of one checkpoint race (audit
            // 2026-10 round 2, R2-Q3).
            return Ok(());
        }
        if checkpoint_sync() {
            return self.checkpoint(block_hash, cursor);
        }
        let sealed_path = self.sealed_log_path();
        if sealed_path.exists() {
            // A compaction that failed left its segment behind (it is still
            // needed: the checkpoint does not cover it). Fold that one first,
            // to the block it ends at -- the forest's head has moved past it
            // with the log since -- and the log is rotated once it is gone.
            let head = match cursor.sealed {
                Some(sealed) if sealed.started_at.elapsed() < COMPACTION_RETRY_PAUSE => return Ok(()),
                Some(sealed) => sealed.head,
                // No fold of it was started in this process: the forest's
                // head, which is the segment's while the log is still empty
                // (a wrong one is refused by the fold, not applied).
                None => self.with_forest("rewrite_checkpoint", |forest| Ok(forest.head()))?,
            };
            warn!(target: "n42.qmdb", path = %sealed_path.display(), block = head.0, "a sealed QMDB log segment is still waiting to be compacted; retrying it");
            self.spawn_compaction(cursor, head);
            return Ok(());
        }
        let head = self.with_forest("rewrite_checkpoint", |forest| Ok(forest.head()))?;
        if head.1 != cursor.head {
            // The forest's head is not the block the log ends at (a deferred
            // canonical move); the segment would not end where its fold
            // looks. The next due block rotates instead.
            debug!(target: "n42.qmdb", forest = %head.1, log = %cursor.head, "QMDB log rotation waits for the forest's head to reach the log's");
            return Ok(());
        }
        // Durable before rotating the log or replacing its checkpoint. Until
        // replacement completes, the old checkpoint's frontier stays in the file.
        // A rotation is never owed: the block that asked is already logged,
        // so a frontier that cannot be written postpones it, not the block.
        if let Err(err) = self.save_checkpoint_frontier(head) {
            warn!(target: "n42.qmdb", %err, block = head.0, "could not write the QMDB checkpoint frontier; the log rotation waits");
            return Ok(());
        }
        let log_path = self.delta_log_path();
        if !log_path.exists() {
            return Ok(());
        }
        std::fs::rename(&log_path, &sealed_path).map_err(|source| NodeStateError::Io {
            path: log_path.clone(),
            source,
        })?;
        // The log starts again from nothing; the cursor's head and slot are
        // unchanged, because checkpoint + sealed segment is the state they
        // describe. Reset before anything below can fail: the rename has
        // happened, and a cursor still at the old length would make the next
        // delta create a fresh log that starts with that many zeros.
        cursor.log_len = 0;
        self.spawn_compaction(cursor, head);
        // The rename made durable, as `write_durably` does: after a crash the
        // segment is found under the name the compaction looks for. Advisory
        // here: a failure is logged, never returned, because the rotation
        // itself is already done.
        if let Err(error) = sync_parent_dir(&sealed_path) {
            tracing::error!(
                target: "n42.qmdb",
                %error, path = %sealed_path.display(),
                "could not fsync the directory after rotating the QMDB delta log; a crash now may lose the rename"
            );
        }
        Ok(())
    }

    /// Starts the thread that folds `forest.log.sealed` into the checkpoint,
    /// ending at `sealed_head`. The cursor's `compacting` flag is set here
    /// and cleared by the thread.
    fn spawn_compaction(&self, cursor: &mut PersistCursor, sealed_head: (u64, B256)) {
        cursor.compacting = true;
        cursor.sealed = Some(SealedSegment { head: sealed_head, started_at: std::time::Instant::now() });
        let state = self.clone();
        let spawned = std::thread::Builder::new()
            .name("qmdb-compact".into())
            .spawn(move || state.compact(sealed_head));
        let mut slot = self.inner.compaction.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        match spawned {
            Ok(handle) => {
                // A finished predecessor's handle is replaced; joining it is
                // free since `compacting` was clear when this one started.
                if let Some(previous) = slot.take() {
                    let _ = previous.join();
                }
                *slot = Some(handle);
            }
            Err(err) => {
                cursor.compacting = false;
                warn!(target: "n42.qmdb", %err, "could not start the QMDB compaction thread; the log keeps growing");
            }
        }
    }

    /// The compaction thread's body: checkpoint + sealed segment, replayed the
    /// way a restart replays them, written as the new checkpoint; then the
    /// segment is deleted. Nothing here takes the forest lock.
    fn compact(&self, sealed_head: (u64, B256)) {
        apply_compact_nice();
        let started = std::time::Instant::now();
        let path = self.snapshot_path();
        let sealed_path = self.sealed_log_path();
        let mut phases = CompactPhases::default();
        let result = (|| -> Result<(u64, u64), NodeStateError> {
            self.save_checkpoint_frontier(sealed_head)?;
            if self.inner.entry_file {
                let ckpt_path = self.ckpt_path();
                let ckpt = read_ckpt(&ckpt_path)?.ok_or_else(|| NodeStateError::NoSnapshot {
                    path: ckpt_path.clone(),
                    head_number: sealed_head.0,
                })?;
                let read_ms = started.elapsed().as_millis() as u64;
                let replay_at = std::time::Instant::now();
                let (ckpt, _) = replay_delta_log(&sealed_path, ckpt, Some(sealed_head.1))?;
                phases.replay_ms = replay_at.elapsed().as_millis() as u64;
                if ckpt.head_hash != sealed_head.1 {
                    return Err(NodeStateError::SnapshotMismatch {
                        snapshot_number: ckpt.head_number,
                        snapshot_hash: ckpt.head_hash,
                        head_number: sealed_head.0,
                        head_hash: sealed_head.1,
                    });
                }
                // The fold head is the forest's, ahead of the database's by
                // the persistence lag. The replaced checkpoint and the folded
                // segment are kept as a pair, so a crash before the database
                // reaches the fold head restarts from them.
                self.archive_pair(&format!("fold-{:020}-{:x}", sealed_head.0, sealed_head.1), &ckpt_path, &sealed_path)?;
                let len = write_ckpt(&ckpt_path, &ckpt, &mut phases)?;
                remove_file_logged(&sealed_path);
                return Ok((len, read_ms));
            }
            let checkpoint = read_snapshot(&path)?.ok_or_else(|| NodeStateError::NoSnapshot {
                path: path.clone(),
                head_number: sealed_head.0,
            })?;
            self.archive_heap_pair(&format!("fold-{:020}-{:x}", sealed_head.0, sealed_head.1), &sealed_path)?;
            let read_ms = started.elapsed().as_millis() as u64;
            let replay_at = std::time::Instant::now();
            let (snapshot, _) = replay_delta_log(&sealed_path, checkpoint, Some(sealed_head.1))?;
            phases.replay_ms = replay_at.elapsed().as_millis() as u64;
            if snapshot.head_hash != sealed_head.1 {
                return Err(NodeStateError::SnapshotMismatch {
                    snapshot_number: snapshot.head_number,
                    snapshot_hash: snapshot.head_hash,
                    head_number: sealed_head.0,
                    head_hash: sealed_head.1,
                });
            }
            let len = write_snapshot(&path, &snapshot, &mut phases)?;
            // The segment goes only once the checkpoint that covers it is on
            // disk; a crash in between leaves a segment a restart skips.
            remove_file_logged(&sealed_path);
            Ok((len, read_ms))
        })();
        let mut cursor = self.cursor();
        cursor.compacting = false;
        match result {
            Ok((len, read_ms)) => {
                cursor.checkpoint_len = len;
                let total_ms = started.elapsed().as_millis() as u64;
                self.note_compaction(len, total_ms, &phases, read_ms);
                info!(
                    target: "n42.qmdb",
                    block = sealed_head.0, block_hash = %sealed_head.1, bytes = len,
                    read_ms, replay_ms = phases.replay_ms, encode_ms = phases.encode_ms,
                    write_ms = phases.write_ms, sync_ms = phases.sync_ms, total_ms,
                    "compacted the QMDB log into a new checkpoint",
                );
            }
            Err(err) => {
                // The files are still consistent (checkpoint + segment + log);
                // the segment is retried at the next due point.
                warn!(target: "n42.qmdb", %err, "QMDB compaction failed; the sealed segment is kept");
            }
        }
        drop(cursor);
        if let Err(err) = self.prune_heap_archives() {
            warn!(target: "n42.qmdb", %err, "could not retire covered recovery archives");
        }
    }

    /// `(compactions, last checkpoint bytes, last total ms, summed total ms)`.
    ///
    /// The `compacted the QMDB log into a new checkpoint` log line carries
    /// the same numbers; this is the same history without a log to parse, so
    /// a bench can show the checkpoint's growth off the fleet.
    pub fn compaction_stats(&self) -> (u64, u64, u64, u64) {
        use std::sync::atomic::Ordering::Relaxed;
        (
            self.inner.compactions.load(Relaxed),
            self.inner.compaction_bytes.load(Relaxed),
            self.inner.compaction_ms.load(Relaxed),
            self.inner.compaction_ms_total.load(Relaxed),
        )
    }

    /// The last compaction's phases in milliseconds: reading the checkpoint,
    /// replaying the sealed segment onto it, encoding it, writing it, making
    /// it durable. The same numbers the log line carries.
    pub fn compaction_phases(&self) -> [u64; 5] {
        *self.inner.compaction_phases.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Records what a compaction cost; see [`Self::compaction_stats`].
    fn note_compaction(&self, bytes: u64, total_ms: u64, phases: &CompactPhases, read_ms: u64) {
        use std::sync::atomic::Ordering::Relaxed;
        self.inner.compactions.fetch_add(1, Relaxed);
        self.inner.compaction_bytes.store(bytes, Relaxed);
        self.inner.compaction_ms.store(total_ms, Relaxed);
        self.inner.compaction_ms_total.fetch_add(total_ms, Relaxed);
        *self.inner.compaction_phases.lock().unwrap_or_else(std::sync::PoisonError::into_inner) =
            [read_ms, phases.replay_ms, phases.encode_ms, phases.write_ms, phases.sync_ms];
    }

    /// Waits for a background compaction, if one is running. For tests and
    /// for a shutdown that wants the checkpoint settled.
    pub fn wait_for_compaction(&self) {
        let handle = self.inner.compaction.lock().unwrap_or_else(std::sync::PoisonError::into_inner).take();
        if let Some(handle) = handle {
            let _ = handle.join();
        }
    }

    /// Writes the whole tree and starts a fresh log, from the live forest.
    fn checkpoint(
        &self,
        target: Option<B256>,
        cursor: &mut PersistCursor,
    ) -> Result<(), NodeStateError> {
        let started = std::time::Instant::now();
        if self.inner.entry_file {
            let ckpt = self.with_forest("checkpoint", |forest| {
                if let Some(block_hash) = target {
                    forest.set_canonical(block_hash)?;
                }
                forest.sync_entries()?;
                let ckpt = forest.checkpoint()?;
                forest.forget_changes();
                let root = forest.root_of(&ckpt.head_hash);
                Ok((ckpt, root))
            })?;
            let (ckpt, root) = ckpt;
            let mut phases = CompactPhases::default();
            let block_hash = ckpt.head_hash;
            self.save_checkpoint_frontier((ckpt.head_number, block_hash))?;
            let archive = self.archive_before_rewrite(&self.ckpt_path(), (ckpt.head_number, block_hash))?;
            let len = write_ckpt(&self.ckpt_path(), &ckpt, &mut phases)?;
            self.record_head_roots(&[(ckpt.head_number, block_hash, root)]);
            if let Some(history) = self.inner.history.get() {
                history.note_checkpoint(&ckpt);
            }
            self.retire_superseded_log(archive.as_deref())?;
            *cursor = PersistCursor {
                head: block_hash,
                next_slot: ckpt.next_slot,
                log_len: 0,
                checkpoint_len: len,
                compacting: cursor.compacting,
                sealed: cursor.sealed,
            };
            let total_ms = started.elapsed().as_millis() as u64;
            self.note_compaction(len, total_ms, &phases, 0);
            info!(
                target: "n42.qmdb",
                block = ckpt.head_number, %block_hash, bytes = len, total_ms,
                "checkpointed the QMDB head (entry file)",
            );
            self.prune_after_rewrite();
            return Ok(());
        }
        let snapshot = self.with_forest("checkpoint#2", |forest| {
            if let Some(block_hash) = target {
                forest.set_canonical(block_hash)?;
            }
            let snapshot = forest.snapshot()?;
            // The changes are in the snapshot now, so the next delta must be
            // measured from it rather than carrying them a second time.
            forest.forget_changes();
            let root = forest.root_of(&snapshot.head_hash);
            Ok((snapshot, root))
        })?;
        let (snapshot, root) = snapshot;
        let block_hash = snapshot.head_hash;
        let path = self.snapshot_path();
        let mut phases = CompactPhases::default();
        self.save_checkpoint_frontier((snapshot.head_number, block_hash))?;
        let archive = self.archive_before_rewrite(&path, (snapshot.head_number, block_hash))?;
        let len = write_snapshot(&path, &snapshot, &mut phases)?;
        self.record_head_roots(&[(snapshot.head_number, block_hash, root)]);
        // Order matters: the log is emptied only once the checkpoint that
        // supersedes it is on disk, so a crash between the two leaves a log
        // that is merely redundant rather than a state with neither.
        self.retire_superseded_log(archive.as_deref())?;
        *cursor = PersistCursor {
            head: block_hash,
            next_slot: snapshot.tree.next_slot,
            log_len: 0,
            checkpoint_len: len,
            compacting: cursor.compacting,
            sealed: cursor.sealed,
        };
        let total_ms = started.elapsed().as_millis() as u64;
        self.note_compaction(len, total_ms, &phases, 0);
        info!(
            target: "n42.qmdb",
            block = snapshot.head_number, %block_hash, bytes = len, total_ms,
            "checkpointed the QMDB head",
        );
        self.prune_after_rewrite();
        Ok(())
    }

    /// The live-forest rewrite's twin of a fold's archive: the checkpoint
    /// `base` about to be replaced and the log the new checkpoint at `head`
    /// supersedes are kept as a `fold-<head>` pair, so a restart below
    /// `head` (the database behind the forest by the persistence lag) can
    /// replay from them. Nothing to keep when there is no checkpoint yet.
    /// Returns the archive's directory, if one was made.
    fn archive_before_rewrite(&self, base: &Path, head: (u64, B256)) -> Result<Option<PathBuf>, NodeStateError> {
        if !base.exists() {
            return Ok(None);
        }
        self.archive_pair(&format!("fold-{:020}-{:x}", head.0, head.1), base, &self.delta_log_path()).map(Some)
    }

    /// Removes the live log a rewritten checkpoint supersedes; `archive` is
    /// the directory [`Self::archive_before_rewrite`] hard-linked it into.
    ///
    /// When the name cannot be removed, the archive and the live log still
    /// share one inode, and the next head's append (from offset 0, the
    /// cursor having moved to the new checkpoint) would empty the archive's
    /// log through it. The archive gets its own copy then, as a rollback
    /// archive always does; if even that fails the rewrite is refused before
    /// the cursor moves (audit 2026-10 D-6).
    fn retire_superseded_log(&self, archive: Option<&Path>) -> Result<(), NodeStateError> {
        let path = self.delta_log_path();
        let error = match remove_live_log(&path) {
            Ok(()) => return Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => error,
        };
        warn!(target: "n42.qmdb", %error, path = %path.display(), "could not remove a superseded QMDB log; its archive gets a copy of its own");
        let Some(archive) = archive else { return Ok(()) };
        let archived = archive.join("forest.log");
        let copy = archive.join(".forest.log.copy");
        let io = |path: &Path, source| NodeStateError::Io { path: path.to_path_buf(), source };
        std::fs::copy(&archived, &copy).map_err(|e| io(&copy, e))?;
        std::fs::File::open(&copy).and_then(|f| f.sync_all()).map_err(|e| io(&copy, e))?;
        std::fs::rename(&copy, &archived).map_err(|e| io(&archived, e))?;
        std::fs::File::open(archive).and_then(|f| f.sync_all()).map_err(|e| io(archive, e))
    }

    /// Retires covered recovery archives after a live-forest rewrite, as a
    /// background fold does after its compaction.
    fn prune_after_rewrite(&self) {
        if let Err(err) = self.prune_heap_archives() {
            warn!(target: "n42.qmdb", %err, "could not retire covered recovery archives");
        }
    }
}

/// The block number a recovery archive is labelled with: the fold head of a
/// `fold-<number>-<hash>-*` archive, the database head of a
/// `rollback-<number>-<hash>-*` one. `None` for anything else (an archive
/// still being written is `.pending-*`).
fn archive_label_number(name: &str) -> Option<u64> {
    let suffix = name.strip_prefix("fold-").or_else(|| name.strip_prefix("rollback-"))?;
    suffix.split('-').next()?.parse().ok()
}

/// How many blocks past an archive's head the durable head must be before the
/// archive retires: the depth an unwind (or a `safe-no-sync` power cut) can
/// take the database back and still find the archive it restarts from.
const ARCHIVE_RETIRE_MARGIN: u64 = 64;

/// Whether the log has grown to the point where the checkpoint is rewritten.
fn checkpoint_due(cursor: &PersistCursor) -> bool {
    cursor.log_len >= cursor.checkpoint_len.saturating_mul(checkpoint_ratio())
        && cursor.log_len >= MIN_LOG_BEFORE_CHECKPOINT
}

impl crate::history::LiveTree for QmdbNodeState {
    fn probe(&self, keys: &[[u8; 32]], retired_since: Option<(B256, u64, usize)>) -> Option<n42_qmdb_state::LiveProbe> {
        // One acquisition for every key of a request.
        self.lock_as("history_probe").as_ref()?.history_probe(keys, retired_since)
    }
}

impl StateProofProvider for QmdbNodeState {
    fn state_root(&self) -> B256 {
        self.lock_as("state_root").as_ref().map(QmdbForest::root).unwrap_or_default()
    }

    fn prove_account(&self, address: Address) -> Option<QmdbProof> {
        self.lock_as("prove_account").as_mut()?.prove_account(address)
    }

    fn prove_storage(&self, address: Address, slot: B256) -> Option<QmdbProof> {
        self.lock_as("prove_storage").as_mut()?.prove_storage(address, slot)
    }

    fn prove_with_root(
        &self,
        address: Address,
        slot: Option<B256>,
    ) -> Result<Option<(QmdbProof, B256)>, n42_qmdb_state::ProofRootMismatch> {
        match self.lock_as("prove_with_root").as_mut() {
            Some(forest) => forest.prove_with_root(address, slot),
            None => Ok(None),
        }
    }
}

/// What a delta log replays onto: the full snapshot (heap mode) or the
/// file-mode checkpoint.
trait DeltaTarget {
    fn apply(&mut self, delta: &ForestDelta) -> Result<(), StateError>;
    fn head_hash(&self) -> B256;
    fn head_number(&self) -> u64;
    fn next_slot(&self) -> u64;
}

impl DeltaTarget for ForestSnapshot {
    fn apply(&mut self, delta: &ForestDelta) -> Result<(), StateError> {
        self.apply_delta(delta)
    }
    fn head_hash(&self) -> B256 {
        self.head_hash
    }
    fn head_number(&self) -> u64 {
        self.head_number
    }
    fn next_slot(&self) -> u64 {
        self.tree.next_slot
    }
}

impl DeltaTarget for ForestCheckpoint {
    fn apply(&mut self, delta: &ForestDelta) -> Result<(), StateError> {
        self.apply_delta(delta)
    }
    fn head_hash(&self) -> B256 {
        self.head_hash
    }
    fn head_number(&self) -> u64 {
        self.head_number
    }
    fn next_slot(&self) -> u64 {
        self.next_slot
    }
}

fn read_ckpt(path: &Path) -> Result<Option<ForestCheckpoint>, NodeStateError> {
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(source) => return Err(NodeStateError::Io { path: path.to_path_buf(), source }),
    };
    bincode::deserialize(&bytes).map(Some).map_err(|source| NodeStateError::Decode { path: path.to_path_buf(), source })
}

/// Where a compaction's wall time went, so the log line says which part of
/// it grew with the state rather than only that the whole did. At 13 MB of
/// checkpoint on the four-node bench shape it reads replay 36, encode 2,
/// write 0, sync 3 of a 44 ms whole -- the checkpoint's write is not the
/// cost, replaying the sealed segment onto it is.
#[derive(Debug, Default, Clone, Copy)]
struct CompactPhases {
    /// Reading the sealed segment and folding its deltas in.
    replay_ms: u64,
    /// Serialising the checkpoint.
    encode_ms: u64,
    /// Writing its bytes.
    write_ms: u64,
    /// Making them durable, with the rename and the directory's fsync.
    sync_ms: u64,
}

/// Writes `bytes` to `temp`, syncs it, renames it over `path` and syncs the
/// directory: after a crash the checkpoint is the old file or the new one,
/// whole. `fs::write` plus `rename` left both the data and the rename to the
/// page cache.
fn write_durably(temp: &Path, path: &Path, bytes: &[u8], phases: &mut CompactPhases) -> std::io::Result<()> {
    use std::io::Write;
    let write_at = std::time::Instant::now();
    let mut file = std::fs::File::create(temp)?;
    file.write_all(bytes)?;
    phases.write_ms = write_at.elapsed().as_millis() as u64;
    let sync_at = std::time::Instant::now();
    file.sync_all()?;
    std::fs::rename(temp, path)?;
    if let Some(dir) = path.parent() {
        std::fs::File::open(dir)?.sync_all()?;
    }
    phases.sync_ms = sync_at.elapsed().as_millis() as u64;
    Ok(())
}

fn write_ckpt(path: &Path, ckpt: &ForestCheckpoint, phases: &mut CompactPhases) -> Result<u64, NodeStateError> {
    let io = |source| NodeStateError::Io { path: path.to_path_buf(), source };
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(io)?;
    }
    let encode_at = std::time::Instant::now();
    let bytes = bincode::serialize(ckpt).map_err(|source| NodeStateError::Decode { path: path.to_path_buf(), source })?;
    phases.encode_ms = encode_at.elapsed().as_millis() as u64;
    let temp = path.with_extension("ckpt.tmp");
    write_durably(&temp, path, &bytes, phases).map_err(io)?;
    Ok(bytes.len() as u64)
}

fn read_snapshot(path: &Path) -> Result<Option<ForestSnapshot>, NodeStateError> {
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(source) => {
            return Err(NodeStateError::Io {
                path: path.to_path_buf(),
                source,
            })
        }
    };
    bincode::deserialize(&bytes)
        .map(Some)
        .map_err(|source| NodeStateError::Decode {
            path: path.to_path_buf(),
            source,
        })
}

/// Writes to a temporary file and renames, so a crash mid-write leaves the
/// previous snapshot rather than a truncated one. A truncated snapshot would
/// fail to decode and stop the node; a stale one is merely behind, which the
/// startup check reports.
fn write_snapshot(path: &Path, snapshot: &ForestSnapshot, phases: &mut CompactPhases) -> Result<u64, NodeStateError> {
    let io = |source| NodeStateError::Io {
        path: path.to_path_buf(),
        source,
    };
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(io)?;
    }
    let encode_at = std::time::Instant::now();
    let bytes = bincode::serialize(snapshot).map_err(|source| NodeStateError::Decode {
        path: path.to_path_buf(),
        source,
    })?;
    phases.encode_ms = encode_at.elapsed().as_millis() as u64;
    let temp = path.with_extension("bin.tmp");
    write_durably(&temp, path, &bytes, phases).map_err(io)?;
    Ok(bytes.len() as u64)
}

/// A delta log record: a length, a digest of the payload, then the payload.
///
/// The digest is what makes a torn tail detectable. A crash between the write
/// and the flush leaves a partial record, and a partial bincode payload can
/// still decode into a structurally valid delta whose contents are nonsense —
/// which, applied, would give a tree that never existed and a root nothing
/// could explain. A record that does not hash to its header is discarded, and
/// with it everything after it.
///
/// The digest is a CRC-32, not a keccak. Detecting a tear wants a checksum,
/// not a cryptographic hash — nothing here is adversarial, the log is the
/// node's own file — and keccak over the payload was **the** cost of a
/// compaction: the sealed segment is as long as the checkpoint by
/// construction ([`checkpoint_due`]), so at the four-node bench tier it is
/// 13 MB of keccak, 36 ms of a 44 ms compaction against 2 ms of encoding and
/// 3 of fsync, and it grows with the chain. A log written before
/// 2026-09-22 carries the keccak digest, so a record is accepted on either,
/// which costs a second pass only over records that fail the first.
const RECORD_HEADER: usize = 12;

/// Whether `header` is the digest of `payload` under either scheme: the
/// CRC-32 written now, or the keccak prefix written before it. A torn record
/// matches neither, with the same probability as before to within a factor
/// of two.
fn digest_matches(header: &[u8], payload: &[u8]) -> bool {
    header == crc32fast::hash(payload).to_le_bytes()
        || header == &alloy_primitives::keccak256(payload)[..4]
}

fn frame_delta(delta: &ForestDelta) -> Result<Vec<u8>, NodeStateError> {
    let payload = bincode::serialize(delta).map_err(|source| NodeStateError::Decode {
        path: PathBuf::from(DELTA_LOG_FILE),
        source,
    })?;
    let digest = crc32fast::hash(&payload).to_le_bytes();
    let mut record = Vec::with_capacity(RECORD_HEADER + payload.len());
    record.extend_from_slice(&(payload.len() as u64).to_le_bytes());
    record.extend_from_slice(&digest);
    record.extend_from_slice(&payload);
    Ok(record)
}

/// Appends one delta at `from`, truncating anything after it, and returns the
/// log's new length.
///
/// Truncating rather than seeking to the end is deliberate: a restart that
/// stopped replaying short of the log's end leaves records describing a future
/// the forest no longer stands in, and appending after them would interleave
/// two histories in one file.
fn append_delta(path: &Path, from: u64, delta: &ForestDelta) -> Result<u64, NodeStateError> {
    use std::io::{Seek, SeekFrom, Write};
    let io = |source| NodeStateError::Io {
        path: path.to_path_buf(),
        source,
    };
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(io)?;
    }
    let record = frame_delta(delta)?;
    #[cfg(test)]
    if FAIL_DELTA_APPEND.with(|fail| match fail.get() {
        0 => false,
        n => {
            fail.set(n - 1);
            n == 1
        }
    }) {
        return Err(io(std::io::Error::from(std::io::ErrorKind::StorageFull)));
    }
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        // Not truncated on open: the length this record belongs after is
        // `from`, which the `set_len` below establishes exactly. Truncating
        // here would throw away every earlier delta.
        .truncate(false)
        .read(true)
        .write(true)
        .open(path)
        .map_err(io)?;
    file.set_len(from).map_err(io)?;
    file.seek(SeekFrom::Start(from)).map_err(io)?;
    file.write_all(&record).map_err(io)?;
    // Durable like the entries it names (`sync_entries_if_file`, fsynced
    // just before): unsynced, an OS crash could keep the entries and lose the
    // delta, and the restart would stand behind the database and refuse to
    // start.
    file.sync_data().map_err(io)?;
    // A log appended from its start was just created (or rotated): its
    // directory entry is made durable too, or an OS crash could keep the
    // synced data blocks and lose the file that holds them.
    if from == 0 {
        sync_parent_dir(path).map_err(io)?;
    }
    Ok(from + record.len() as u64)
}

/// Syncs the directory holding `path`, so a create or a rename in it is
/// durable.
fn sync_parent_dir(path: &Path) -> std::io::Result<()> {
    match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => std::fs::File::open(dir)?.sync_all(),
        _ => Ok(()),
    }
}

/// The blocks a delta log names, in its order, up to a torn record.
fn log_blocks(path: &Path) -> std::io::Result<Vec<(u64, B256)>> {
    #[derive(serde::Deserialize)]
    struct Prefix {
        _version: u32,
        head_number: u64,
        head_hash: B256,
    }
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error),
    };
    let mut rest = &bytes[..];
    let mut blocks = Vec::new();
    while let Some((header, after)) = rest.split_at_checked(RECORD_HEADER) {
        let len = header[..8].iter().rev().fold(0u64, |len, byte| len << 8 | u64::from(*byte));
        let Some((payload, next)) = usize::try_from(len).ok().and_then(|len| after.split_at_checked(len)) else { break };
        if !digest_matches(&header[8..], payload) {
            break;
        }
        let Ok(block) = bincode::deserialize::<Prefix>(payload) else { break };
        blocks.push((block.head_number, block.head_hash));
        rest = next;
    }
    Ok(blocks)
}

/// Replays `path` onto `checkpoint`, stopping at `head_hash` if it is reached.
///
/// Returns the state and how many bytes of the log it accounts for, so a later
/// append writes over whatever was left rather than after it.
fn replay_delta_log<T: DeltaTarget>(
    path: &Path,
    checkpoint: T,
    stop_at: Option<B256>,
) -> Result<(T, u64), NodeStateError> {
    let mut state = checkpoint;
    if stop_at == Some(state.head_hash()) {
        // Already there. Anything in the log describes blocks past the head,
        // which will arrive again through the engine.
        return Ok((state, 0));
    }
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok((state, 0)),
        Err(source) => {
            return Err(NodeStateError::Io {
                path: path.to_path_buf(),
                source,
            })
        }
    };
    // A lower height after a forward delta is a real branch rewind, not
    // evidence that the checkpoint already covers it. Locate coverage using
    // the checkpoint's exact identity instead of comparing with a moving head.
    #[derive(serde::Deserialize)]
    struct Prefix {
        version: u32,
        head_number: u64,
        head_hash: B256,
        base_next_slot: u64,
        next_slot: u64,
    }
    let mut scan = 0usize;
    let mut covered = 0usize;
    let mut highest = None::<u64>;
    while scan + RECORD_HEADER <= bytes.len() {
        let len = u64::from_le_bytes(bytes[scan..scan + 8].try_into().expect("eight bytes"));
        let Ok(len) = usize::try_from(len) else { break };
        let start = scan + RECORD_HEADER;
        let Some(end) = start.checked_add(len) else { break };
        let Some(payload) = bytes.get(start..end) else { break };
        if !digest_matches(&bytes[scan + 8..start], payload) { break; }
        // The legacy codec deliberately permits trailing bytes. Decoding only
        // this fixed prefix avoids allocating/copying large appended entries.
        let Ok(prefix) = bincode::deserialize::<Prefix>(payload) else { break };
        if prefix.version != ForestDelta::VERSION || prefix.base_next_slot > prefix.next_slot { break; }
        highest = Some(highest.map_or(prefix.head_number, |head| head.max(prefix.head_number)));
        if (prefix.head_number, prefix.head_hash, prefix.next_slot) ==
            (state.head_number(), state.head_hash(), state.next_slot())
        {
            covered = end;
        }
        scan = end;
    }
    // A sealed segment wholly below the new checkpoint was folded by
    // compaction before its deletion was interrupted. Current logs can start
    // with a genuine rewind, so this exception belongs only to sealed files.
    if covered == 0 && path.file_name().is_some_and(|name| name == SEALED_LOG_FILE)
        && highest.is_some_and(|head| head <= state.head_number())
    {
        covered = scan;
    }
    let mut at = covered;
    let mut good = covered as u64;
    while at + RECORD_HEADER <= bytes.len() {
        let len = u64::from_le_bytes(
            bytes[at..at + 8].try_into().expect("eight bytes"),
        );
        // Every one of these is a bound on a number that came out of a file a
        // crash may have cut in half. A torn length field is the whole reason
        // the digest below exists, and computing `start + len` before checking
        // it would wrap before the digest ever got a look.
        let Ok(len) = usize::try_from(len) else { break };
        let start = at + RECORD_HEADER;
        let Some(end) = start.checked_add(len) else { break };
        let Some(payload) = bytes.get(start..end) else { break };
        if !digest_matches(&bytes[at + 8..start], payload) {
            warn!(target: "n42.qmdb", offset = at, "QMDB delta log is torn here; ignoring the rest");
            break;
        }
        let Ok(delta) = bincode::deserialize::<ForestDelta>(payload) else {
            warn!(target: "n42.qmdb", offset = at, "QMDB delta did not decode; ignoring the rest");
            break;
        };
        state.apply(&delta)?;
        at = end;
        good = at as u64;
        if stop_at == Some(state.head_hash()) {
            break;
        }
    }
    Ok((state, good))
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_genesis::Genesis;

    fn qmdb_chain() -> Arc<ChainSpec> {
        let genesis: Genesis = serde_json::from_str(
            r#"{
                "config": { "chainId": 1143, "shanghaiTime": 0, "cancunTime": 0, "stateScheme": "qmdb" },
                "alloc": { "0x0000000000000000000000000000000000000001": { "balance": "0x64" } },
                "difficulty": "0x0", "gasLimit": "0x1c9c380", "timestamp": "0x0",
                "extraData": "0x", "nonce": "0x0",
                "mixHash": "0x0000000000000000000000000000000000000000000000000000000000000000",
                "coinbase": "0x0000000000000000000000000000000000000000",
                "number": "0x0", "gasUsed": "0x0",
                "parentHash": "0x0000000000000000000000000000000000000000000000000000000000000000"
            }"#,
        )
        .unwrap();
        Arc::new(crate::chainspec::with_declared_state_scheme(genesis.into()).unwrap())
    }

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("n42-qmdb-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    fn deferred_chain() -> Arc<ChainSpec> {
        let mut genesis = qmdb_chain().genesis.clone();
        genesis.config.extra_fields.insert("deferredExecutionTime".into(), serde_json::json!(0));
        genesis.config.extra_fields.insert("deferredExecutionDepth".into(), serde_json::json!(2));
        Arc::new(crate::chainspec::with_declared_state_scheme(genesis.into()).unwrap())
    }

    #[test]
    fn deferred_parent_restores_from_logs_and_survives_checkpoint_compaction() {
        use alloy_primitives::U256;
        use n42_qmdb_state::AccountState;
        for entry_file in [false, true] {
            let chain = deferred_chain();
            let dir = scratch(if entry_file { "deferred-file" } else { "deferred-heap" });
            let state = QmdbNodeState::new_with_entry_file(chain.clone(), &dir, entry_file);
            state.set_persist_batch(false);
            state.set_canonical_defer(false);
            state.initialize((0, chain.genesis_hash())).unwrap();
            let mut parent = chain.genesis_hash();
            let mut roots = Vec::new();
            let hashes = [B256::repeat_byte(0x81), B256::repeat_byte(0x82), B256::repeat_byte(0x83)];
            for (index, hash) in hashes.iter().enumerate() {
                let number = index as u64 + 1;
                let mut changes = BlockChanges::new();
                changes.set_account(
                    Address::with_last_byte(3),
                    AccountState { nonce: number, balance: U256::from(number), code_hash: B256::ZERO },
                );
                let prepared = state.compute(parent, &changes).unwrap();
                roots.push(prepared.root);
                state.insert(*hash, number, prepared).unwrap();
                state.on_canonical(*hash).unwrap();
                parent = *hash;
            }
            let log_before = std::fs::read(state.delta_log_path()).unwrap();
            let entries_before = entry_file.then(|| std::fs::read(state.entry_file_path()).unwrap());
            assert_eq!(state.persisted_state_root(2, hashes[1]).unwrap(), roots[1]);
            assert_eq!(std::fs::read(state.delta_log_path()).unwrap(), log_before);
            if let Some(bytes) = entries_before {
                assert_eq!(std::fs::read(state.entry_file_path()).unwrap(), bytes);
            }
            assert!(state.persisted_state_root(2, B256::repeat_byte(0x99)).is_err());
            // Also cover an interrupted log rotation: historical replay must
            // read the sealed segment before the current log.
            std::fs::rename(state.delta_log_path(), state.sealed_log_path()).unwrap();
            assert_eq!(state.persisted_state_root(2, hashes[1]).unwrap(), roots[1]);
            std::fs::rename(state.sealed_log_path(), state.delta_log_path()).unwrap();
            // Sync compaction deletes the history that supplied root(2).
            state.checkpoint(Some(hashes[2]), &mut state.cursor()).unwrap();
            let restarted = QmdbNodeState::new_with_entry_file(chain, &dir, entry_file);
            assert_eq!(restarted.persisted_state_root(2, hashes[1]).unwrap(), roots[1]);
            restarted.initialize((3, hashes[2])).unwrap();
            assert_eq!(restarted.state_root(), roots[2]);
            // Either mode reads an older block from the pair the rewrite
            // archived, exactly -- the launch asks for the deferred parent
            // below a fold that ran ahead of the database (audit 2026-10
            // D-1); without that archive, an arbitrary older block or
            // corrupt frontier must not get the head root substituted for
            // its missing historical root.
            assert_eq!(restarted.persisted_state_root(1, hashes[0]).unwrap(), roots[0]);
            std::fs::remove_dir_all(dir.join("recovery-archive")).unwrap();
            assert!(restarted.persisted_state_root(1, hashes[0]).is_err());
            let mut corrupt = std::fs::read(restarted.frontier_path()).unwrap();
            corrupt[35] ^= 1;
            std::fs::write(restarted.frontier_path(), corrupt).unwrap();
            assert!(restarted.persisted_state_root(2, hashes[1]).is_err());
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    /// What one block writes: the accounts by their last byte, `None` deletes.
    fn writes(accounts: &[(u8, Option<u64>)]) -> BlockChanges {
        use n42_qmdb_state::AccountState;
        let mut changes = BlockChanges::new();
        for (last, balance) in accounts {
            let address = Address::with_last_byte(*last);
            match balance {
                Some(balance) => changes.set_account(
                    address,
                    AccountState { nonce: 1, balance: alloy_primitives::U256::from(*balance), code_hash: B256::ZERO },
                ),
                None => changes.delete_account(address),
            };
        }
        changes
    }

    fn block_on(state: &QmdbNodeState, parent: B256, number: u64, hash: B256, changes: &BlockChanges, canonical: bool) -> B256 {
        let prepared = state.compute(parent, changes).unwrap();
        let root = prepared.root;
        state.insert(hash, number, prepared).unwrap();
        if canonical {
            state.on_canonical(hash).unwrap();
        }
        root
    }

    /// The restored head's sibling, and a sibling of its child, are computed on the restored
    /// forest to the roots a node gets that never saw them; both ways there
    /// and back; again after another restart; with the log sealed and folded.
    #[test]
    fn a_sibling_of_the_restored_head_is_computed_and_becomes_canonical() {
        let chain = qmdb_chain();
        let genesis = chain.genesis_hash();
        let h = |byte: u8| B256::repeat_byte(byte);
        let first = writes(&[(3, Some(1)), (4, Some(2)), (5, Some(3)), (6, Some(4))]);
        // B deletes 4, creates 7, writes 3 and leaves 6; C goes on from there.
        let b = writes(&[(3, Some(10)), (4, None), (7, Some(5))]);
        let c = writes(&[(4, Some(11)), (5, None), (7, None), (8, Some(1))]);
        let rival_b = writes(&[(3, None), (4, Some(9)), (6, Some(8)), (7, Some(6))]);
        let rival_c = writes(&[(3, Some(2)), (4, Some(7)), (7, Some(8)), (9, Some(1))]);
        let reference = |blocks: &[&BlockChanges]| {
            let dir = scratch("rival-reference");
            let state = QmdbNodeState::new_with_entry_file(chain.clone(), &dir, true);
            state.set_persist_batch(false);
            state.set_canonical_defer(false);
            state.initialize((0, genesis)).unwrap();
            let mut parent = genesis;
            for (at, changes) in blocks.iter().enumerate() {
                let hash = B256::repeat_byte(0xe0 + at as u8);
                block_on(&state, parent, at as u64 + 1, hash, changes, true);
                parent = hash;
            }
            let root = state.state_root();
            let _ = std::fs::remove_dir_all(dir);
            root
        };
        for sealed in ["log", "sealed", "folded"] {
            let dir = scratch(&format!("rival-{sealed}"));
            let open = |below: &[(u64, B256, B256)], head: (u64, B256)| {
                let state = QmdbNodeState::new_with_entry_file(chain.clone(), &dir, true);
                state.set_persist_batch(false);
                state.set_canonical_defer(false);
                state.initialize(head).unwrap();
                state.wait_for_compaction();
                assert_eq!(state.restore_below_head(below), (below.len(), None), "{sealed}");
                state
            };
            let state = open(&[], (0, genesis));
            let r1 = block_on(&state, genesis, 1, h(1), &first, true);
            let r2 = block_on(&state, h(1), 2, h(2), &b, true);
            let r3 = block_on(&state, h(2), 3, h(3), &c, true);
            if sealed != "log" {
                std::fs::rename(state.delta_log_path(), state.sealed_log_path()).unwrap();
            }
            if sealed == "folded" {
                state.compact((3, h(3)));
            }
            drop(state);
            // Only the head is filed until `restore_below_head`.
            let bare = open(&[], (3, h(3)));
            assert!(bare.compute(h(2), &rival_c).is_err());
            bare.wait_for_compaction();
            drop(bare);
            let before = std::fs::read(dir.join(ENTRY_FILE)).ok();
            let below = [(2, h(2), r2), (1, h(1), r1)];
            let state = open(&below, (3, h(3)));
            assert_eq!(before, std::fs::read(dir.join(ENTRY_FILE)).ok(), "filing writes nothing");
            assert_eq!(state.state_root(), r3);
            // C's sibling, then back to C, then B's sibling with a child.
            let root = block_on(&state, h(2), 3, h(0x33), &rival_c, true);
            assert_eq!(root, reference(&[&first, &b, &rival_c]), "{sealed}");
            state.on_canonical(h(3)).unwrap();
            assert_eq!(state.state_root(), r3);
            let root = block_on(&state, h(1), 2, h(0x22), &rival_b, true);
            assert_eq!(root, reference(&[&first, &rival_b]), "{sealed}");
            let root_c = block_on(&state, h(0x22), 3, h(0x23), &c, true);
            let expected = reference(&[&first, &rival_b, &c]);
            assert_eq!(root_c, expected, "{sealed}");
            state.wait_for_compaction();
            drop(state);
            let state = open(&[], (3, h(0x23)));
            assert_eq!(state.state_root(), expected, "{sealed}");
            drop(state);
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// The node ends at any moment after a sibling of the database's head was
    /// computed: a start at the old head finds its state, and the sibling can
    /// be computed again.
    #[test]
    fn a_start_at_the_old_head_after_the_tree_moved_to_a_sibling() {
        fn copy(from: &Path, to: &Path) {
            std::fs::create_dir_all(to).unwrap();
            for file in std::fs::read_dir(from).unwrap().map(Result::unwrap) {
                if file.file_type().unwrap().is_dir() {
                    copy(&file.path(), &to.join(file.file_name()));
                } else {
                    std::fs::copy(file.path(), to.join(file.file_name())).unwrap();
                }
            }
        }
        let chain = qmdb_chain();
        let genesis = chain.genesis_hash();
        let h = |byte: u8| B256::repeat_byte(byte);
        let first = writes(&[(3, Some(1)), (4, Some(2)), (5, Some(3)), (6, Some(4))]);
        let b = writes(&[(3, Some(10)), (4, None), (7, Some(5))]);
        let c = writes(&[(4, Some(11)), (5, None), (7, None), (8, Some(1))]);
        let rival = writes(&[(3, None), (4, Some(9)), (6, Some(8)), (7, Some(6)), (9, Some(9)), (10, Some(9))]);
        let nothing = writes(&[]);
        for (case, third) in [("two blocks", &c), ("an empty block", &nothing)] {
            for restarted in [false, true] {
                for moment in ["computed", "filed", "canonical", "with a child", "folded", "back and forth"] {
                    let name = format!("{case}, {moment}, restarted {restarted}");
                    let (dir, killed) = (scratch("moved"), scratch("moved-killed"));
                    let open = |dir: &Path, head: (u64, B256), below: &[(u64, B256, B256)]| {
                        let state = QmdbNodeState::new_with_entry_file(chain.clone(), dir, true);
                        state.set_persist_batch(false);
                        state.set_canonical_defer(false);
                        state.initialize(head).unwrap_or_else(|error| panic!("{name}: {error}"));
                        state.wait_for_compaction();
                        assert_eq!(state.restore_below_head(below), (below.len(), None), "{name}");
                        state
                    };
                    let mut state = open(&dir, (0, genesis), &[]);
                    let entries = |state: &QmdbNodeState| {
                        state.with_forest("test", |forest| forest.sync_entries()).unwrap();
                        std::fs::read(state.entry_file_path()).unwrap()
                    };
                    let r1 = block_on(&state, genesis, 1, h(1), &first, true);
                    let first_len = entries(&state).len();
                    let r2 = block_on(&state, h(1), 2, h(2), &b, true);
                    let r3 = block_on(&state, h(2), 3, h(3), third, true);
                    let head_entries = entries(&state);
                    let head_len = head_entries.len();
                    let below = [(2, h(2), r2), (1, h(1), r1)];
                    if restarted {
                        drop(state);
                        state = open(&dir, (3, h(3)), &below);
                    }
                    let prepared = state.compute(h(1), &rival).unwrap();
                    let root = prepared.root;
                    if moment != "computed" {
                        state.insert(h(0x22), 2, prepared).unwrap();
                    }
                    if ["canonical", "with a child", "folded", "back and forth"].contains(&moment) {
                        state.on_canonical(h(0x22)).unwrap();
                    }
                    if moment == "with a child" {
                        block_on(&state, h(0x22), 3, h(0x23), &c, true);
                    }
                    if moment == "folded" {
                        std::fs::rename(state.delta_log_path(), state.sealed_log_path()).unwrap();
                        state.compact((2, h(0x22)));
                    }
                    if moment == "back and forth" {
                        state.on_canonical(h(3)).unwrap();
                        assert_eq!(state.state_root(), r3, "{name}");
                        state.on_canonical(h(0x22)).unwrap();
                    }
                    // Its files as they are, with the process still there.
                    copy(&dir, &killed);
                    drop(state);
                    // A start on them ended while it wrote the entries back.
                    let (cut, half) = (scratch("moved-cut"), scratch("moved-half"));
                    for (dir, length) in [(&cut, first_len), (&half, (first_len + head_len) / 2)] {
                        copy(&killed, dir);
                        let entries = std::fs::read(dir.join(ENTRY_FILE)).unwrap();
                        let whole = [&entries[..first_len], &head_entries[first_len..]].concat();
                        std::fs::write(dir.join(ENTRY_FILE), &whole[..length]).unwrap();
                    }
                    // Without the kept entries or with a damaged one, the
                    // start is refused with the files as they were, or right.
                    for damage in ["missing", "damaged"] {
                        let dir = scratch("moved-damaged");
                        copy(&killed, &dir);
                        for file in std::fs::read_dir(dir.join("entries.kept")).unwrap().map(|file| file.unwrap().path()) {
                            if damage == "missing" {
                                std::fs::remove_file(file).unwrap();
                            } else {
                                let mut bytes = std::fs::read(&file).unwrap();
                                *bytes.last_mut().unwrap() ^= 1;
                                std::fs::write(file, bytes).unwrap();
                            }
                        }
                        let files = |dir: &Path| {
                            [ENTRY_FILE, HEAD_ROOTS_FILE, DELTA_LOG_FILE].map(|file| std::fs::read(dir.join(file)).ok())
                        };
                        let before = files(&dir);
                        let state = QmdbNodeState::new_with_entry_file(chain.clone(), &dir, true);
                        match state.initialize((3, h(3))) {
                            Ok(()) => assert_eq!(state.state_root(), r3, "{name}, {damage}"),
                            // The record of the head's root stands, and says so.
                            Err(NodeStateError::RestoredRootMismatch { .. } | NodeStateError::State(_)) => {
                                assert_eq!((damage, HeadRoots::read(&dir.join(HEAD_ROOTS_FILE), 3, h(3)).unwrap()), ("missing", Some(r3)), "{name}");
                            }
                            Err(error) => {
                                assert!(matches!(error, NodeStateError::KeptEntries { .. } | NodeStateError::UncheckedBranch { .. }), "{name}, {damage}: {error}");
                                assert_eq!(files(&dir), before, "{name}, {damage}");
                            }
                        }
                        drop(state);
                        let _ = std::fs::remove_dir_all(&dir);
                    }
                    for dir in [&cut, &half, &killed, &dir] {
                        let state = open(dir, (3, h(3)), &below);
                        assert_eq!(state.state_root(), r3, "{name}");
                        assert_eq!(state.unchecked_restart(), None, "{name}");
                        drop(state);
                        // Its root is on record again.
                        let state = open(dir, (3, h(3)), &below);
                        assert_eq!((state.state_root(), state.unchecked_restart()), (r3, None), "{name}");
                        let prepared = state.compute(h(1), &rival).unwrap();
                        assert_eq!(prepared.root, root, "{name}");
                        state.insert(h(0x22), 2, prepared).unwrap();
                        state.on_canonical(h(0x22)).unwrap();
                        drop(state);
                        assert_eq!(open(dir, (2, h(0x22)), &[]).state_root(), root, "{name}: the sibling is the head");
                        let _ = std::fs::remove_dir_all(dir);
                    }
                }
            }
        }
    }

    /// A start without a root to check against: refused when the logs show
    /// another branch at the head's height, at any place; else as before.
    #[test]
    fn a_start_without_a_recorded_root_beside_another_branch_is_refused() {
        let chain = qmdb_chain();
        let genesis = chain.genesis_hash();
        let h = |byte: u8| B256::repeat_byte(byte);
        for (case, refused) in [("one branch", false), ("ahead", false), ("sibling", true), ("sibling, sealed", true), ("sibling, folded", true), ("below", true)] {
            let dir = scratch("unchecked-branch");
            let state = QmdbNodeState::new_with_entry_file(chain.clone(), &dir, true);
            state.set_persist_batch(false);
            state.set_canonical_defer(false);
            state.initialize((0, genesis)).unwrap();
            let mut parent = genesis;
            for n in 1..=if case == "ahead" { 4 } else { 3u8 } {
                block_on(&state, parent, n.into(), h(n), &writes(&[(n + 2, Some(n.into()))]), true);
                parent = h(n);
            }
            if case.starts_with("sibling") {
                block_on(&state, h(2), 3, h(0x33), &writes(&[(5, Some(9))]), true);
            }
            if case == "below" {
                block_on(&state, h(1), 2, h(0x22), &writes(&[(4, Some(9))]), true);
            }
            if case.contains(", ") {
                std::fs::rename(state.delta_log_path(), state.sealed_log_path()).unwrap();
            }
            if case.ends_with("folded") {
                state.compact((3, h(0x33)));
            }
            drop(state);
            let _ = std::fs::remove_dir_all(dir.join("entries.kept"));
            std::fs::write(dir.join(HEAD_ROOTS_FILE), []).unwrap();
            let entries = std::fs::read(dir.join(ENTRY_FILE)).unwrap();
            let state = QmdbNodeState::new_with_entry_file(chain.clone(), &dir, true);
            match state.initialize((3, h(3))) {
                Ok(()) => assert!(!refused && state.unchecked_restart().is_some(), "{case}"),
                Err(error) => {
                    assert!(refused && matches!(error, NodeStateError::UncheckedBranch { number: 3, .. }), "{case}: {error}");
                    assert!(error.to_string().contains("rebuild the node in a new directory"));
                    assert_eq!(std::fs::read(dir.join(ENTRY_FILE)).unwrap(), entries, "{case}");
                }
            }
            state.wait_for_compaction();
            drop(state);
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    /// What cannot be filed is named, and the start goes on with the rest.
    #[test]
    fn a_block_below_the_head_that_cannot_be_filed_is_named() {
        let chain = qmdb_chain();
        let genesis = chain.genesis_hash();
        let dir = scratch("rival-left-out");
        let h = |byte: u8| B256::repeat_byte(byte);
        let mut roots = Vec::new();
        {
            let state = QmdbNodeState::new_with_entry_file(chain.clone(), &dir, true);
            state.set_persist_batch(false);
            state.set_canonical_defer(false);
            state.initialize((0, genesis)).unwrap();
            for n in 1..=3u8 {
                let parent = if n == 1 { genesis } else { h(n - 1) };
                roots.push(block_on(&state, parent, n.into(), h(n), &writes(&[(n + 2, Some(n.into()))]), true));
            }
        }
        let open = || {
            let state = QmdbNodeState::new_with_entry_file(chain.clone(), &dir, true);
            state.initialize((3, h(3))).unwrap();
            state
        };
        let (filed, left) = open().restore_below_head(&[(2, h(2), roots[1]), (1, h(0x99), roots[0])]);
        assert_eq!((filed, left.map(|(at, _)| at)), (1, Some((1, h(0x99)))));
        let state = open();
        let (filed, left) = state.restore_below_head(&[(2, h(2), roots[0])]);
        assert_eq!(filed, 0);
        assert!(left.unwrap().1.contains("recorded root"));
        assert_eq!(state.state_root(), roots[2], "the head stands as before");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn deferred_parent_survives_background_compaction_and_a_torn_restart_boundary() {
        for entry_file in [false, true] {
            let chain = deferred_chain();
            let dir = scratch(if entry_file { "deferred-bg-file" } else { "deferred-bg-heap" });
            let state = QmdbNodeState::new_with_entry_file(chain.clone(), &dir, entry_file);
            state.set_persist_batch(false);
            state.set_canonical_defer(false);
            state.initialize((0, chain.genesis_hash())).unwrap();
            let mut parent = chain.genesis_hash();
            let hashes = [B256::repeat_byte(0x91), B256::repeat_byte(0x92), B256::repeat_byte(0x93)];
            for (index, hash) in hashes.iter().enumerate() {
                let prepared = state.compute(parent, &BlockChanges::new()).unwrap();
                state.insert(*hash, index as u64 + 1, prepared).unwrap();
                state.on_canonical(*hash).unwrap();
                parent = *hash;
            }
            let root = state.root_of(&hashes[1]).unwrap();
            state.save_checkpoint_frontier((3, hashes[2])).unwrap();
            std::fs::rename(state.delta_log_path(), state.sealed_log_path()).unwrap();
            let sealed = std::fs::read(state.sealed_log_path()).unwrap();
            state.compact((3, hashes[2]));
            assert!(!state.sealed_log_path().exists(), "compaction must complete");
            let reader = QmdbNodeState::new_with_entry_file(chain, &dir, entry_file);
            assert_eq!(reader.persisted_state_root(2, hashes[1]).unwrap(), root);
            // Crash after the new checkpoint rename but before segment removal.
            std::fs::write(state.sealed_log_path(), sealed).unwrap();
            assert_eq!(reader.persisted_state_root(2, hashes[1]).unwrap(), root);
            reader.initialize((3, hashes[2])).unwrap();
            reader.wait_for_compaction();
            assert_eq!(reader.state_root(), state.state_root());
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    #[test]
    fn compacted_heap_checkpoint_recovers_a_database_rollback_and_its_parent() {
        use alloy_primitives::U256;
        use n42_qmdb_state::AccountState;
        let chain = deferred_chain();
        let dir = scratch("archive-database-rollback");
        let state = QmdbNodeState::new_with_entry_file(chain.clone(), &dir, false);
        state.set_persist_batch(false);
        state.set_canonical_defer(false);
        let mut parent = chain.genesis_hash();
        state.initialize((0, parent)).unwrap();
        let mut roots = Vec::new();
        let hashes = [B256::repeat_byte(0xb1), B256::repeat_byte(0xb2), B256::repeat_byte(0xb3), B256::repeat_byte(0xb4)];
        for (index, hash) in hashes.iter().enumerate() {
            let number = index as u64 + 1;
            let mut changes = BlockChanges::new();
            changes.set_account(Address::with_last_byte(3), AccountState { nonce: number, balance: U256::from(number), code_hash: B256::ZERO });
            let prepared = state.compute(parent, &changes).unwrap();
            roots.push(prepared.root);
            state.insert(*hash, number, prepared).unwrap();
            state.on_canonical(*hash).unwrap();
            parent = *hash;
        }
        std::fs::rename(state.delta_log_path(), state.sealed_log_path()).unwrap();
        state.compact((4, hashes[3]));
        assert!(!state.sealed_log_path().exists());
        let reader = QmdbNodeState::new_with_entry_file(chain.clone(), &dir, false);
        assert_eq!(reader.persisted_state_root(1, hashes[0]).unwrap(), roots[0]);
        reader.remember_checkpoint_parent((2, hashes[1]), hashes[0], roots[0]).unwrap();
        reader.initialize((2, hashes[1])).unwrap();
        assert_eq!(reader.state_root(), roots[1]);
        assert_eq!(read_snapshot(&reader.snapshot_path()).unwrap().unwrap().head_number, 2);
        let again = QmdbNodeState::new_with_entry_file(chain, &dir, false);
        again.initialize((2, hashes[1])).unwrap();
        assert_eq!(again.state_root(), roots[1]);
        let durable = Arc::new(std::sync::atomic::AtomicU64::new(4));
        let boundary = durable.clone();
        reader.set_durable_head_reader(move || Some(boundary.load(std::sync::atomic::Ordering::Relaxed)));
        reader.prune_heap_archives().unwrap();
        assert!(reader.archived_heap_snapshot((1, hashes[0])).unwrap().is_some(), "database parent may still need the folded segment");
        durable.store(6, std::sync::atomic::Ordering::Relaxed);
        reader.prune_heap_archives().unwrap();
        assert!(reader.archived_heap_snapshot((1, hashes[0])).unwrap().is_some(), "within the unwind margin");
        durable.store(6 + ARCHIVE_RETIRE_MARGIN, std::sync::atomic::Ordering::Relaxed);
        reader.prune_heap_archives().unwrap();
        assert!(reader.archived_heap_snapshot((1, hashes[0])).unwrap().is_none(), "covered compaction history can retire");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn rollback_archive_keeps_independent_current_logs_and_repeated_attempts() {
        let chain = deferred_chain();
        let dir = scratch("archive-current-log-copy");
        let state = QmdbNodeState::new_with_entry_file(chain.clone(), &dir, false);
        state.set_persist_batch(false);
        state.set_canonical_defer(false);
        state.initialize((0, chain.genesis_hash())).unwrap();
        let hash = B256::repeat_byte(0xc1);
        let prepared = state.compute(chain.genesis_hash(), &BlockChanges::new()).unwrap();
        state.insert(hash, 1, prepared).unwrap();
        state.on_canonical(hash).unwrap();
        let log = state.delta_log_path();
        std::fs::write(&log, b"first future log").unwrap();
        state.archive_heap_pair("rollback-00000000000000000001-test", &log).unwrap();
        std::fs::write(&log, b"second future log").unwrap();
        state.archive_heap_pair("rollback-00000000000000000001-test", &log).unwrap();
        std::fs::write(&log, b"replacement current log").unwrap();
        let mut logs: Vec<_> = std::fs::read_dir(dir.join("recovery-archive")).unwrap()
            .map(|entry| std::fs::read(entry.unwrap().path().join("forest.log")).unwrap()).collect();
        logs.sort();
        assert_eq!(logs, vec![b"first future log".to_vec(), b"second future log".to_vec()]);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn rollback_archives_retire_by_the_fold_rule_oldest_first() {
        let chain = deferred_chain();
        let dir = scratch("archive-rollback-prune");
        let state = QmdbNodeState::new_with_entry_file(chain.clone(), &dir, false);
        state.set_persist_batch(false);
        state.set_canonical_defer(false);
        state.initialize((0, chain.genesis_hash())).unwrap();
        let log = state.delta_log_path();
        for number in [1u64, 2, 3, 5] {
            std::fs::write(&log, format!("future log {number}")).unwrap();
            state.archive_heap_pair(&format!("rollback-{:020}-{:x}", number, B256::repeat_byte(number as u8)), &log).unwrap();
        }
        state.archive_heap_pair(&format!("fold-{:020}-{:x}", 1, B256::repeat_byte(0xf1)), &log).unwrap();
        let archived = || {
            let mut names: Vec<_> = std::fs::read_dir(dir.join("recovery-archive")).unwrap()
                .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
                .filter_map(|name| archive_label_number(&name).map(|number| (name.split('-').next().unwrap().to_owned(), number)))
                .collect();
            names.sort();
            names
        };
        assert_eq!(archived().len(), 5);
        // No durable boundary: nothing is guessed away.
        state.prune_heap_archives().unwrap();
        assert_eq!(archived().len(), 5);
        let durable = Arc::new(std::sync::atomic::AtomicU64::new(4 + ARCHIVE_RETIRE_MARGIN));
        let boundary = durable.clone();
        state.set_durable_head_reader(move || Some(boundary.load(std::sync::atomic::Ordering::Relaxed)));
        state.prune_heap_archives().unwrap();
        // Block 3 is the durable head's parent (less the margin) and stays, as for a fold.
        assert_eq!(archived(), vec![("rollback".to_owned(), 3), ("rollback".to_owned(), 5)]);
        durable.store(7 + ARCHIVE_RETIRE_MARGIN, std::sync::atomic::Ordering::Relaxed);
        state.prune_heap_archives().unwrap();
        assert!(archived().is_empty());
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Audit 2026-10 D-7: the durable head can move back (an unwind, or
    /// MDBX's `safe-no-sync` after a power cut), so an archive is retired
    /// only once the durable head is a margin past it.
    #[test]
    fn an_archive_outlives_the_durable_head_by_a_margin() {
        let chain = deferred_chain();
        let dir = scratch("archive-margin");
        let state = QmdbNodeState::new_with_entry_file(chain.clone(), &dir, false);
        state.initialize((0, chain.genesis_hash())).unwrap();
        let log = state.delta_log_path();
        std::fs::write(&log, "a log").unwrap();
        state.archive_heap_pair(&format!("fold-{:020}-{:x}", 10, B256::repeat_byte(0xa)), &log).unwrap();
        let durable = Arc::new(std::sync::atomic::AtomicU64::new(12));
        let boundary = durable.clone();
        state.set_durable_head_reader(move || Some(boundary.load(std::sync::atomic::Ordering::Relaxed)));
        let kept = || std::fs::read_dir(dir.join("recovery-archive")).unwrap().count();
        state.prune_heap_archives().unwrap();
        assert_eq!(kept(), 1, "two blocks past it is within the margin");
        durable.store(11 + ARCHIVE_RETIRE_MARGIN, std::sync::atomic::Ordering::Relaxed);
        state.prune_heap_archives().unwrap();
        assert_eq!(kept(), 1, "the margin's last block");
        durable.store(12 + ARCHIVE_RETIRE_MARGIN, std::sync::atomic::Ordering::Relaxed);
        state.prune_heap_archives().unwrap();
        assert_eq!(kept(), 0);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn archive_labels_name_their_block() {
        assert_eq!(archive_label_number("fold-00000000000000000012-ab-77-0"), Some(12));
        assert_eq!(archive_label_number("rollback-00000000000000000034-cd-77-1"), Some(34));
        assert_eq!(archive_label_number(".pending-77-2"), None);
        assert_eq!(archive_label_number("other-00000000000000000001"), None);
    }

    #[test]
    fn a_frontier_write_failure_preserves_the_checkpoint_and_replay_log() {
        let chain = deferred_chain();
        let dir = scratch("deferred-write-failure");
        let state = QmdbNodeState::new_with_entry_file(chain, &dir, false);
        state.set_persist_batch(false);
        state.set_canonical_defer(false);
        let mut parent = state.inner.chain.genesis_hash();
        state.initialize((0, parent)).unwrap();
        let hashes = [B256::repeat_byte(0xa1), B256::repeat_byte(0xa2), B256::repeat_byte(0xa3)];
        for (index, hash) in hashes.iter().enumerate() {
            let prepared = state.compute(parent, &BlockChanges::new()).unwrap();
            state.insert(*hash, index as u64 + 1, prepared).unwrap();
            state.on_canonical(*hash).unwrap();
            parent = *hash;
        }
        let snapshot = std::fs::read(state.snapshot_path()).unwrap();
        let log = std::fs::read(state.delta_log_path()).unwrap();
        // The checkpoint is at genesis, which needs no frontier record.
        match std::fs::remove_file(state.frontier_path()) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => panic!("{e}"),
        }
        // A directory in place of the file forces an actual I/O failure even
        // when the tests run with permission to bypass mode bits.
        std::fs::create_dir(state.frontier_path()).unwrap();
        assert!(state.checkpoint(Some(hashes[2]), &mut state.cursor()).is_err());
        assert_eq!(std::fs::read(state.snapshot_path()).unwrap(), snapshot);
        assert_eq!(std::fs::read(state.delta_log_path()).unwrap(), log);
        std::fs::remove_dir(state.frontier_path()).unwrap();
        assert_eq!(state.persisted_state_root(2, hashes[1]).unwrap(), state.root_of(&hashes[1]).unwrap());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn forest_release_queue_returns_full_and_disconnected_batches() {
        let (send, recv) = std::sync::mpsc::sync_channel(1);
        assert!(try_queue_release(&send, 1).is_none());
        assert_eq!(try_queue_release(&send, 2), Some(2));
        assert_eq!(recv.recv().unwrap(), 1);
        drop(recv);
        assert_eq!(try_queue_release(&send, 3), Some(3));
    }

    #[test]
    fn nothing_works_before_initialisation() {
        let state = QmdbNodeState::new(qmdb_chain(), scratch("uninit"));
        assert!(matches!(
            state.compute(B256::ZERO, &BlockChanges::new()),
            Err(NodeStateError::Uninitialised)
        ));
    }

    /// A rename asked for while the forest is held is queued, not waited for,
    /// and the next taker of the lock -- any taker -- sees it applied; with the
    /// lock free it runs at once. The alternate is used when `from` is gone.
    #[test]
    fn a_rename_behind_a_holder_is_queued_and_seen_by_the_next_taker() {
        let chain = qmdb_chain();
        let state = QmdbNodeState::new(chain.clone(), scratch("rename-defer"));
        let genesis_hash = chain.genesis_hash();
        state.initialize((0, genesis_hash)).unwrap();
        let built = B256::repeat_byte(0x21);
        let root = state.compute(genesis_hash, &BlockChanges::new()).unwrap().root;
        state.validate_block(genesis_hash, built, 1, &BlockChanges::new(), root).unwrap();

        let sealed = B256::repeat_byte(0x22);
        {
            let _held = state.lock_as("test holder");
            assert_eq!(state.rename_or_defer(built, None, sealed).unwrap(), RenameOutcome::Deferred);
        }
        // The next taker applies the queue before it reads.
        assert_eq!(state.root_of(&sealed), Some(root));
        assert_eq!(state.root_of(&built), None);

        // Lock free: applied now; `from` gone, so the alternate is moved.
        let resealed = B256::repeat_byte(0x23);
        assert_eq!(
            state.rename_or_defer(B256::repeat_byte(0x99), Some(sealed), resealed).unwrap(),
            RenameOutcome::Applied
        );
        assert_eq!(state.root_of(&resealed), Some(root));
        // A rename of a block never filed fails when applied now.
        assert!(state.rename_or_defer(B256::repeat_byte(0x98), None, B256::repeat_byte(0x97)).is_err());
    }

    /// A deferred rename whose `from` is not filed when it is drained (gone,
    /// as a trimmed record is) is counted and kept as an alias; once a block
    /// is filed under `from`, the sealed hash resolves through it.
    #[test]
    fn a_failed_deferred_rename_is_counted_and_kept_as_an_alias() {
        let chain = qmdb_chain();
        let state = QmdbNodeState::new(chain.clone(), scratch("rename-alias"));
        let genesis_hash = chain.genesis_hash();
        state.initialize((0, genesis_hash)).unwrap();
        let built = B256::repeat_byte(0x31);
        let sealed = B256::repeat_byte(0x32);
        {
            let _held = state.lock_as("test holder");
            assert_eq!(state.rename_or_defer(built, None, sealed).unwrap(), RenameOutcome::Deferred);
        }
        // The next taker drains the queue: `built` is not filed, so it fails.
        assert_eq!(state.root_of(&sealed), None);
        assert_eq!(state.offlock_counters().failed_renames, 1);
        assert_eq!(state.inner.rename_alias_count.load(std::sync::atomic::Ordering::Acquire), 1);

        // The block shows up under `from`: the sealed hash now resolves.
        let root = state.compute(genesis_hash, &BlockChanges::new()).unwrap().root;
        state.validate_block(genesis_hash, built, 1, &BlockChanges::new(), root).unwrap();
        assert_eq!(state.root_of(&sealed), Some(root));
        assert_eq!(state.root_of(&built), None, "moved, not copied");
        assert_eq!(state.inner.rename_alias_count.load(std::sync::atomic::Ordering::Acquire), 0);
        assert_eq!(state.offlock_counters().failed_renames, 1);
    }

    /// A superseded file that is already gone is not an error, and one that
    /// cannot be removed is logged rather than panicking or failing the caller.
    #[test]
    fn a_superseded_file_that_cannot_be_removed_is_only_logged() {
        let dir = scratch("remove-logged");
        std::fs::create_dir_all(&dir).unwrap();
        remove_file_logged(dir.join("absent.log"));
        let file = dir.join("present.log");
        std::fs::write(&file, b"x").unwrap();
        remove_file_logged(&file);
        assert!(!file.exists());
        // A directory where the file should be: `remove_file` refuses it.
        let stuck = dir.join("stuck.log");
        std::fs::create_dir_all(&stuck).unwrap();
        remove_file_logged(&stuck);
        assert!(stuck.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_genesis_database_is_seeded_from_the_alloc() {
        let chain = qmdb_chain();
        let state = QmdbNodeState::new(chain.clone(), scratch("genesis"));
        state.initialize((0, chain.genesis_hash())).unwrap();
        assert_eq!(state.state_root(), chain.genesis_header.state_root);
    }

    /// The chain spec was parsed without the scheme, so its genesis header
    /// carries an MPT root. Seeding from the alloc gives a QMDB root, and the two
    /// must not be silently reconciled.
    #[test]
    fn a_genesis_built_for_mpt_is_refused() {
        let genesis: Genesis = serde_json::from_str(
            r#"{
                "config": { "chainId": 1143, "shanghaiTime": 0, "cancunTime": 0 },
                "alloc": { "0x0000000000000000000000000000000000000001": { "balance": "0x64" } },
                "difficulty": "0x0", "gasLimit": "0x1c9c380", "timestamp": "0x0",
                "extraData": "0x", "nonce": "0x0",
                "mixHash": "0x0000000000000000000000000000000000000000000000000000000000000000",
                "coinbase": "0x0000000000000000000000000000000000000000",
                "number": "0x0", "gasUsed": "0x0",
                "parentHash": "0x0000000000000000000000000000000000000000000000000000000000000000"
            }"#,
        )
        .unwrap();
        let chain: Arc<ChainSpec> = Arc::new(genesis.into());
        let state = QmdbNodeState::new(chain.clone(), scratch("mpt-genesis"));
        assert!(matches!(
            state.initialize((0, chain.genesis_hash())),
            Err(NodeStateError::GenesisRootMismatch { .. })
        ));
    }

    #[test]
    fn the_head_survives_a_restart_and_a_stale_snapshot_is_refused() {
        let chain = qmdb_chain();
        let dir = scratch("restart");
        let genesis_hash = chain.genesis_hash();

        let state = QmdbNodeState::new(chain.clone(), &dir);
        state.initialize((0, genesis_hash)).unwrap();
        let block1 = B256::repeat_byte(0x11);
        let root = state
            .validate_block(genesis_hash, block1, 1, &BlockChanges::new(), {
                // Compute the expected root first so the header "matches".
                state.compute(genesis_hash, &BlockChanges::new()).unwrap().root
            })
            .unwrap();
        state.on_canonical(block1).unwrap();

        // A new process, same directory, database at block 1.
        let restarted = QmdbNodeState::new(chain.clone(), &dir);
        restarted.initialize((1, block1)).unwrap();
        assert_eq!(restarted.head(), Some((1, block1)));
        assert_eq!(restarted.state_root(), root);

        // A database that moved on without this forest.
        let behind = QmdbNodeState::new(chain, &dir);
        assert!(matches!(
            behind.initialize((5, B256::repeat_byte(0x55))),
            Err(NodeStateError::SnapshotMismatch { .. })
        ));
    }

    /// The delta log rotates. A five-minute fleet run never reaches this — the
    /// log has to outgrow the checkpoint first, which on a small chain takes
    /// about a thousand blocks — so the one path that deletes state on disk is
    /// the one a live test would not have covered.
    #[test]
    fn the_log_rotates_into_a_new_checkpoint_and_the_head_still_restores() {
        use n42_qmdb_state::AccountState;
        use alloy_primitives::{Address, U256};

        let chain = qmdb_chain();
        let dir = scratch("rotate");
        let state = QmdbNodeState::new(chain.clone(), &dir);
        state.initialize((0, chain.genesis_hash())).unwrap();

        let mut parent = chain.genesis_hash();
        let mut root = B256::ZERO;
        let mut rotated = false;
        let mut previous_log = 0u64;
        for number in 1..=20_000u64 {
            // A fresh account every block, so every delta carries an append and
            // the log grows the way a real one does.
            let mut changes = BlockChanges::new();
            changes.set_account(
                Address::from_word(B256::from(U256::from(number))),
                AccountState { nonce: number, balance: U256::from(number), code_hash: B256::ZERO },
            );
            let hash = B256::from(U256::from(number) << 64);
            let prepared = state.compute(parent, &changes).unwrap();
            root = prepared.root;
            state.insert(hash, number, prepared).unwrap();
            state.on_canonical(hash).unwrap();
            let log = std::fs::metadata(state.delta_log_path()).map(|m| m.len()).unwrap_or(0);
            // A rotation is the log getting shorter: the checkpoint that
            // replaced it is on disk and the log started again.
            if log < previous_log {
                rotated = true;
            }
            previous_log = log;
            parent = hash;
        }
        assert!(rotated, "the log never outgrew its checkpoint, last size {previous_log}");
        // The compaction runs behind the chain; once it is done the sealed
        // segment is in the checkpoint and gone from the directory.
        state.wait_for_compaction();
        assert!(!state.sealed_log_path().exists(), "a sealed segment survived its compaction");
        assert!(!state.cursor().compacting);

        // What rotation is for: a node that restarts after one restores the
        // same state, from a checkpoint it never wrote the whole of per block.
        let restarted = QmdbNodeState::new(chain, &dir);
        restarted.initialize((20_000, parent)).unwrap();
        assert_eq!(restarted.head(), Some((20_000, parent)));
        assert_eq!(restarted.state_root(), root);
    }

    /// Audit 2026-10 D-2: a compaction that fails once (here: the archive
    /// directory cannot be made) leaves its sealed segment behind, and a
    /// later checkpoint retries it. The retry must fold the segment up to
    /// the block it ends at -- not the forest's head, which the regrown log
    /// has carried past it -- so once the fault is gone the segment is
    /// folded, the log rotates again and the head still restores.
    #[test]
    fn a_failed_compaction_is_retried_to_the_segments_own_head() {
        use n42_qmdb_state::AccountState;
        use alloy_primitives::{Address, U256};

        for entry_file in [false, true] {
            let chain = qmdb_chain();
            let dir = scratch(if entry_file { "retry-file" } else { "retry-heap" });
            let state = QmdbNodeState::new_with_entry_file(chain.clone(), &dir, entry_file);
            state.initialize((0, chain.genesis_hash())).unwrap();
            // A file where the archive directory goes: every fold fails.
            let blocker = dir.join("recovery-archive");
            std::fs::write(&blocker, b"not a directory").unwrap();

            let mut parent = chain.genesis_hash();
            let mut root = B256::ZERO;
            let mut number = 0u64;
            let block = |state: &QmdbNodeState, parent: &mut B256, root: &mut B256, number: &mut u64| {
                *number += 1;
                let mut changes = BlockChanges::new();
                changes.set_account(
                    Address::from_word(B256::from(U256::from(*number))),
                    AccountState { nonce: *number, balance: U256::from(*number), code_hash: B256::ZERO },
                );
                let hash = B256::from(U256::from(*number) << 64);
                let prepared = state.compute(*parent, &changes).unwrap();
                *root = prepared.root;
                state.insert(hash, *number, prepared).unwrap();
                state.on_canonical(hash).unwrap();
                *parent = hash;
            };
            while !state.sealed_log_path().exists() {
                assert!(number < 20_000, "the log never rotated");
                block(&state, &mut parent, &mut root, &mut number);
            }
            state.wait_for_compaction();
            assert!(state.sealed_log_path().exists(), "the first fold failed and kept its segment");

            // The fault clears; the chain goes on until the retry has had
            // more than one chance.
            std::fs::remove_file(&blocker).unwrap();
            let failed_at = number;
            while state.sealed_log_path().exists() && number < failed_at + 40_000 {
                block(&state, &mut parent, &mut root, &mut number);
                state.wait_for_compaction();
            }
            assert!(
                !state.sealed_log_path().exists(),
                "the segment sealed at block {failed_at} was never folded ({entry_file})"
            );

            let restarted = QmdbNodeState::new_with_entry_file(chain, &dir, entry_file);
            restarted.initialize((number, parent)).unwrap();
            assert_eq!(restarted.state_root(), root);
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    /// A node can stop while a compaction is in flight: the checkpoint is
    /// then behind, the sealed segment carries the blocks up to the rotation
    /// and the log the ones after it. A restart replays all three in order,
    /// and resumes the compaction. And if the node stopped between the new
    /// checkpoint's rename and the segment's deletion, the segment describes
    /// blocks the checkpoint already holds, and the replay skips them.
    #[test]
    fn a_restart_during_compaction_replays_the_sealed_segment_then_the_log() {
        use n42_qmdb_state::AccountState;
        use alloy_primitives::{Address, U256};

        let chain = qmdb_chain();
        let dir = scratch("sealed");
        let state = QmdbNodeState::new(chain.clone(), &dir);
        state.initialize((0, chain.genesis_hash())).unwrap();

        let mut parent = chain.genesis_hash();
        let mut roots = vec![state.state_root()];
        let mut hashes = vec![parent];
        let mut advance = |state: &QmdbNodeState, number: u64, parent: &mut B256| {
            let mut changes = BlockChanges::new();
            changes.set_account(
                Address::from_word(B256::from(U256::from(number))),
                AccountState { nonce: number, balance: U256::from(number), code_hash: B256::ZERO },
            );
            let hash = B256::from(U256::from(number) << 64);
            let prepared = state.compute(*parent, &changes).unwrap();
            roots.push(prepared.root);
            state.insert(hash, number, prepared).unwrap();
            state.on_canonical(hash).unwrap();
            hashes.push(hash);
            *parent = hash;
        };
        for number in 1..=5 {
            advance(&state, number, &mut parent);
        }
        // The rotation by hand, without the thread that would fold it in: the
        // state a crash mid-compaction leaves. The cursor's log length starts
        // again, as `rewrite_checkpoint` leaves it.
        std::fs::rename(state.delta_log_path(), state.sealed_log_path()).unwrap();
        state.cursor().log_len = 0;
        for number in 6..=10 {
            advance(&state, number, &mut parent);
        }
        let sealed_copy = dir.join("sealed.copy");
        std::fs::copy(state.sealed_log_path(), &sealed_copy).unwrap();
        drop(state);

        // Checkpoint (block 1) + sealed segment (2-5) + log (6-10).
        let restarted = QmdbNodeState::new(chain.clone(), &dir);
        restarted.initialize((10, hashes[10])).unwrap();
        assert_eq!(restarted.head(), Some((10, hashes[10])));
        assert_eq!(restarted.state_root(), roots[10]);
        // The interrupted compaction resumed and finished: the checkpoint now
        // stands at block 5 and the segment is gone.
        restarted.wait_for_compaction();
        assert!(!restarted.sealed_log_path().exists());
        // The checkpoint stands at block 5 whichever form it takes: the
        // version-1 snapshot with every entry, or the file-mode checkpoint.
        let (at, len) = if restarted.uses_entry_file() {
            let ckpt = read_ckpt(&restarted.ckpt_path()).unwrap().unwrap();
            ((ckpt.head_number, ckpt.head_hash), std::fs::metadata(restarted.ckpt_path()).unwrap().len())
        } else {
            let checkpoint = read_snapshot(&restarted.snapshot_path()).unwrap().unwrap();
            ((checkpoint.head_number, checkpoint.head_hash), std::fs::metadata(restarted.snapshot_path()).unwrap().len())
        };
        assert_eq!(at, (5, hashes[5]));
        assert_eq!(restarted.cursor().checkpoint_len, len);
        drop(restarted);

        // The segment reappears although the checkpoint covers it (a crash
        // between the checkpoint's rename and the segment's deletion): every
        // delta in it is skipped, the log still applies, the root is the same.
        std::fs::copy(&sealed_copy, dir.join(SEALED_LOG_FILE)).unwrap();
        let again = QmdbNodeState::new(chain.clone(), &dir);
        again.initialize((10, hashes[10])).unwrap();
        assert_eq!(again.state_root(), roots[10]);
        again.wait_for_compaction();
        assert!(!again.sealed_log_path().exists());
        drop(again);

        // And a plain restart after all of it, the ordinary way.
        let plain = QmdbNodeState::new(chain, &dir);
        plain.initialize((10, hashes[10])).unwrap();
        assert_eq!(plain.state_root(), roots[10]);
        assert_eq!(plain.head(), Some((10, hashes[10])));
    }

    /// A crash can cut the log in half. The last record is then partly there,
    /// and a partly-there bincode payload can still decode into a structurally
    /// valid delta whose contents are nonsense — which, applied, would give a
    /// tree that never existed and a root nothing could explain. The record's
    /// digest is what stops that, so it is worth a test that actually tears one.
    #[test]
    fn a_torn_log_costs_the_last_block_and_not_the_state() {
        use n42_qmdb_state::AccountState;
        use alloy_primitives::{Address, U256};

        let chain = qmdb_chain();
        let dir = scratch("torn");
        let state = QmdbNodeState::new(chain.clone(), &dir);
        state.initialize((0, chain.genesis_hash())).unwrap();

        let mut parent = chain.genesis_hash();
        let mut hashes = vec![parent];
        let mut roots = vec![state.state_root()];
        for number in 1..=5u64 {
            let mut changes = BlockChanges::new();
            changes.set_account(
                Address::from_word(B256::from(U256::from(number))),
                AccountState { nonce: number, balance: U256::from(number), code_hash: B256::ZERO },
            );
            let hash = B256::from(U256::from(number) << 64);
            let prepared = state.compute(parent, &changes).unwrap();
            roots.push(prepared.root);
            state.insert(hash, number, prepared).unwrap();
            state.on_canonical(hash).unwrap();
            hashes.push(hash);
            parent = hash;
        }

        // Tear the tail: the last record loses its final bytes, as a process
        // killed between the write and the flush would leave it.
        let log = state.delta_log_path();
        let len = std::fs::metadata(&log).unwrap().len();
        std::fs::OpenOptions::new().write(true).open(&log).unwrap().set_len(len - 12).unwrap();

        // Block 4 is intact and restores exactly.
        let restarted = QmdbNodeState::new(chain.clone(), &dir);
        restarted.initialize((4, hashes[4])).unwrap();
        assert_eq!(restarted.head(), Some((4, hashes[4])));
        assert_eq!(restarted.state_root(), roots[4]);

        // Block 5 is the one that was torn away, and the node says so rather
        // than starting on a state it cannot account for.
        let ahead = QmdbNodeState::new(chain, &dir);
        assert!(matches!(
            ahead.initialize((5, hashes[5])),
            Err(NodeStateError::SnapshotMismatch { .. })
        ));
    }

    /// Blocks on a state, as the file-mode tests need them.
    fn advance(state: &QmdbNodeState, number: u64, parent: B256) -> (B256, B256) {
        use n42_qmdb_state::AccountState;
        use alloy_primitives::{Address, U256};
        let mut changes = BlockChanges::new();
        // Two accounts a block: one new, one rewritten every block, so every
        // block appends and retires slots.
        changes.set_account(
            Address::from_word(B256::from(U256::from(number))),
            AccountState { nonce: number, balance: U256::from(number), code_hash: B256::ZERO },
        );
        changes.set_account(
            Address::from_word(B256::from(U256::from(7u64))),
            AccountState { nonce: number, balance: U256::from(number * 3), code_hash: B256::ZERO },
        );
        let hash = B256::from(U256::from(number) << 64);
        let prepared = state.compute(parent, &changes).unwrap();
        let root = prepared.root;
        state.insert(hash, number, prepared).unwrap();
        state.on_canonical(hash).unwrap();
        (hash, root)
    }

    /// The entry file is the persistence: a node stops after its deltas,
    /// restarts from `forest.ckpt` plus the entry file, and stands at the
    /// same root; a torn tail on the entry file past the checkpoint (a
    /// crash between the file append and the delta) is dropped.
    #[test]
    fn the_entry_file_restores_the_head_and_survives_a_torn_tail() {
        let chain = qmdb_chain();
        let dir = scratch("entry-file");
        let state = QmdbNodeState::new_with_entry_file(chain.clone(), &dir, true);
        state.initialize((0, chain.genesis_hash())).unwrap();
        assert!(state.ckpt_path().exists(), "file mode writes its checkpoint at once");
        let mut parent = chain.genesis_hash();
        let mut root = B256::ZERO;
        for number in 1..=40 {
            let (hash, r) = advance(&state, number, parent);
            parent = hash;
            root = r;
        }
        assert!(!state.snapshot_path().exists(), "no version-1 checkpoint in file mode");
        state.wait_for_compaction();
        drop(state);

        let restarted = QmdbNodeState::new_with_entry_file(chain.clone(), &dir, true);
        restarted.initialize((40, parent)).unwrap();
        assert_eq!(restarted.head(), Some((40, parent)));
        assert_eq!(restarted.state_root(), root);
        assert!(restarted.lock_as("the_entry_file_restores_the_head_and_survives_a_torn_tail").as_ref().unwrap().has_entry_file());
        // A block after the restart appends to the same file and persists.
        let (hash41, root41) = advance(&restarted, 41, parent);
        drop(restarted);

        // Garbage past the end of the file: records a crash appended after
        // the last delta, and half a record on top.
        {
            use std::io::Write;
            let mut f = std::fs::OpenOptions::new().append(true).open(dir.join(ENTRY_FILE)).unwrap();
            f.write_all(&[0xAB; 100]).unwrap();
        }
        let again = QmdbNodeState::new_with_entry_file(chain.clone(), &dir, true);
        again.initialize((41, hash41)).unwrap();
        assert_eq!(again.state_root(), root41);
        // Its export is the full slot history, dead entries included.
        let portable = again.portable_export(1143, chain.genesis_hash()).unwrap();
        assert!(!portable.is_empty());
        // And a fresh file-mode node initialised from it stands at the same root.
        let imported_dir = scratch("entry-file-portable-import");
        let imported = QmdbNodeState::new_with_entry_file(chain.clone(), &imported_dir, true);
        imported.initialize_from_portable(&portable, 1143, chain.genesis_hash(), (41, hash41), root41).unwrap();
        assert_eq!(imported.state_root(), root41);
        drop(imported);
        let _ = std::fs::remove_dir_all(&imported_dir);
    }

    /// A file-mode node whose tree was compacted restarts on the two entry
    /// files at the same root, and refuses a v1 portable export, naming the
    /// rule; the entry stats report the relocated bytes.
    #[test]
    fn a_compacted_node_restarts_and_refuses_a_portable_export() {
        use alloy_primitives::{Address, U256};
        use n42_qmdb_state::AccountState;
        let chain = qmdb_chain();
        let dir = scratch("compacted-export");
        let state = QmdbNodeState::new_with_entry_file(chain.clone(), &dir, true);
        state.initialize((0, chain.genesis_hash())).unwrap();
        // 2,100 accounts, then all of them rewritten: the first twig dies.
        let mut parent = chain.genesis_hash();
        for number in 1..=2u64 {
            let mut changes = BlockChanges::new();
            for i in 100..2200u64 {
                changes.set_account(
                    Address::from_word(B256::from(U256::from(i))),
                    AccountState { nonce: number, balance: U256::from(i), code_hash: B256::ZERO },
                );
            }
            let hash = B256::from(U256::from(number) << 64);
            let prepared = state.compute(parent, &changes).unwrap();
            state.insert(hash, number, prepared).unwrap();
            state.on_canonical(hash).unwrap();
            parent = hash;
        }
        // Enough small blocks that the forest lets the first two go.
        let mut root = B256::ZERO;
        for number in 3..=80 {
            let (hash, r) = advance(&state, number, parent);
            parent = hash;
            root = r;
        }
        state.wait_for_compaction();
        let report = state
            .lock_as("a_compacted_node_restarts_and_refuses_a_portable_export")
            .as_mut()
            .unwrap()
            .compact_twigs(u64::MAX, 0.5, 4)
            .unwrap();
        assert!(report.twigs >= 1, "{report:?}");
        assert_eq!(state.state_root(), root);
        assert_eq!(state.entry_stats().unwrap().relocated_bytes, report.bytes_written);
        drop(state);

        let restarted = QmdbNodeState::new_with_entry_file(chain.clone(), &dir, true);
        restarted.initialize((80, parent)).unwrap();
        assert_eq!(restarted.state_root(), root);
        assert_eq!(restarted.entry_stats().unwrap().relocated_bytes, report.bytes_written);
        drop(restarted);
        let refused = QmdbNodeState::new_with_entry_file(chain.clone(), &dir, true).portable_export_as(
            1143,
            chain.genesis_hash(),
            Some(n42_twig_core::qmdb_compat::PortableFormat::V1),
        );
        let error = refused.unwrap_err();
        assert!(matches!(error, NodeStateError::PortableCompacted { .. }), "{error}");
        assert!(error.to_string().contains("compaction off"), "{error}");

        // The tombstone layout (design 6) is what it writes by default, and a
        // node with the entry file starts from it at the same root and
        // follows the source's next block; a heap node refuses it by name.
        let source = QmdbNodeState::new_with_entry_file(chain.clone(), &dir, true);
        let v2 = source.portable_export(1143, chain.genesis_hash()).unwrap();
        assert_eq!(&v2[..8], n42_twig_core::qmdb_compat::PORTABLE_SNAPSHOT_MAGIC_V2);
        let verified = n42_twig_core::qmdb_compat::verify_portable_stream(v2.as_slice(), 1143, &chain.genesis_hash().0).unwrap();
        assert!(verified.tombstones > 0 && verified.root == root.0, "{verified:?}");
        let target_dir = scratch("compacted-v2-target");
        let target = QmdbNodeState::new_with_entry_file(chain.clone(), &target_dir, true);
        target.initialize_from_portable(&v2, 1143, chain.genesis_hash(), (80, parent), root).unwrap();
        assert_eq!(target.state_root(), root);
        source.initialize((80, parent)).unwrap();
        let (_, source_root) = advance(&source, 81, parent);
        let (_, target_root) = advance(&target, 81, parent);
        assert_eq!(source_root, target_root);
        // The imported node is compacted too: v1 refused, v2 again.
        drop(target);
        let reopened = QmdbNodeState::new_with_entry_file(chain.clone(), &target_dir, true);
        assert!(matches!(
            reopened.portable_export_as(1143, chain.genesis_hash(), Some(n42_twig_core::qmdb_compat::PortableFormat::V1)),
            Err(NodeStateError::PortableCompacted { .. })
        ));
        assert_eq!(&reopened.portable_export(1143, chain.genesis_hash()).unwrap()[..8], b"N42QMDB\x03");
        let heap = QmdbNodeState::new_with_entry_file(chain.clone(), scratch("compacted-v2-heap"), false);
        let error = heap.initialize_from_portable(&v2, 1143, chain.genesis_hash(), (80, parent), root).unwrap_err();
        assert!(error.to_string().contains("entry file"), "{error}");
        assert!(!heap.is_initialized());
        let _ = std::fs::remove_dir_all(&target_dir);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A second initialisation of a state with entry compaction on finds
    /// the thread running and starts no second one.
    #[test]
    fn a_second_initialisation_starts_no_second_compaction_thread() {
        use crate::entry_compaction::EntryCompactConfig;
        let chain = qmdb_chain();
        let dir = scratch("entry-compaction-one-thread");
        let state = QmdbNodeState::new_with_entry_file(chain.clone(), &dir, true);
        state.set_entry_compact_config(EntryCompactConfig { enabled: true, dead_fraction: 0.5, twigs_per_block: 4, retain: 2 });
        state.initialize((0, chain.genesis_hash())).unwrap();
        let first = state.inner.entry_compaction.thread.lock().unwrap().as_ref().map(|handle| handle.thread().id());
        assert!(first.is_some());
        state.spawn_entry_compaction();
        let second = state.inner.entry_compaction.thread.lock().unwrap().as_ref().map(|handle| handle.thread().id());
        assert_eq!(first, second);
        drop(state);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Stage 3 end to end: a node with its read view compacts below the
    /// persisted head, the view is retargeted and answers the same, the old
    /// bytes wait until the view's journals let go and are then punched, and
    /// the node restarts on the punched files at the same root with a view
    /// that reads the moved keys from `entries.relocated`.
    #[test]
    fn an_entry_compaction_round_retargets_the_view_then_punches_and_restarts() {
        use crate::entry_compaction::EntryCompactConfig;
        use alloy_primitives::{Address, U256};
        use n42_qmdb_state::AccountState;
        let chain = qmdb_chain();
        let dir = scratch("entry-compaction-round");
        let config = EntryCompactConfig { enabled: false, dead_fraction: 0.5, twigs_per_block: 4, retain: 2 };
        let state = QmdbNodeState::new_with_entry_file(chain.clone(), &dir, true);
        state.set_read_view_wanted(true);
        state.set_entry_compact_config(config);
        state.initialize((0, chain.genesis_hash())).unwrap();
        let view = state.read_view().expect("the view is built at initialisation");
        let address = |i: u64| Address::from_word(B256::from(U256::from(i)));
        // 2,100 accounts, then 1,500 of them rewritten: most of twig 0 dies.
        let mut parent = chain.genesis_hash();
        let mut hashes = vec![parent];
        for (number, range) in [(1u64, 100..2200u64), (2, 100..1600)] {
            let mut changes = BlockChanges::new();
            for i in range {
                changes.set_account(address(i), AccountState { nonce: number, balance: U256::from(i), code_hash: B256::ZERO });
            }
            let hash = B256::from(U256::from(number) << 64);
            let prepared = state.compute(parent, &changes).unwrap();
            state.insert(hash, number, prepared).unwrap();
            state.on_canonical(hash).unwrap();
            parent = hash;
            hashes.push(hash);
        }
        // Blocks 3..=99 follow, the database persisting 30 blocks behind
        // (within the forest's 64-block keep for the view).
        let mut root = B256::ZERO;
        let persist_to = |state: &QmdbNodeState, hashes: &[B256], from: u64, to: u64| {
            for number in from..=to {
                state.on_persisted(&[(number, hashes[number as usize])]);
            }
        };
        for number in 3..=60 {
            let (hash, r) = advance(&state, number, parent);
            parent = hash;
            root = r;
            hashes.push(hash);
            // The forest trims the records below the view's keep at the
            // next block, as it does on a running node.
            if number > 30 {
                persist_to(&state, &hashes, number - 30, number - 30);
            }
        }
        let nonce = |i: u64| if i < 1600 { 2 } else { 1 };
        let check = |view: &crate::read_view::QmdbReadView, at: u64| {
            for i in (100..2200).step_by(13) {
                assert_eq!(view.account(&address(i), at).map(|a| a.map(|a| a.nonce)), Some(Some(nonce(i))), "account {i} at {at}");
            }
        };
        // The database is through block 30; the round compacts below 28.
        assert!(view.is_valid());
        let round = state.compact_entries_round(8).unwrap();
        assert!(round.horizon.is_some() && round.twigs >= 1 && round.moves > 0, "{round:?}");
        assert!(round.waiting >= 1 && round.punched_ranges == 0, "the view's journals still name twig 0: {round:?}");
        assert!(view.is_valid());
        check(&view, 30);
        assert_eq!(state.state_root(), root);
        // The chain goes on to 99 and the database to 97: the journals filed
        // before the move fall out of the view's 64, and the next round punches.
        for number in 61..=99 {
            let (hash, r) = advance(&state, number, parent);
            parent = hash;
            root = r;
            hashes.push(hash);
            persist_to(&state, &hashes, number - 30, number - 30);
        }
        persist_to(&state, &hashes, 70, 97);
        let punched = state.compact_entries_round(0).unwrap();
        assert!(punched.punched_ranges >= 1 && punched.punched_bytes > 0 && punched.waiting == 0, "{punched:?}");
        assert!(view.is_valid());
        check(&view, 97);
        let stats = state.entry_stats().unwrap();
        assert_eq!(stats.punched_bytes, punched.punched_bytes);
        assert_eq!(state.state_root(), root);
        assert_eq!(state.entry_compaction_totals().3, punched.punched_bytes);
        state.wait_for_compaction();
        drop(view);
        drop(state);

        let restarted = QmdbNodeState::new_with_entry_file(chain.clone(), &dir, true);
        restarted.set_read_view_wanted(true);
        restarted.initialize((99, parent)).unwrap();
        assert_eq!(restarted.state_root(), root);
        assert_eq!(restarted.entry_stats().unwrap().punched_bytes, punched.punched_bytes);
        check(&restarted.read_view().expect("rebuilt on the punched files"), 99);
        // A compacted node is a pruned node to the v1 format; it writes v2
        // (design 6).
        assert!(matches!(
            restarted.portable_export_as(1143, chain.genesis_hash(), Some(n42_twig_core::qmdb_compat::PortableFormat::V1)),
            Err(NodeStateError::PortableCompacted { .. })
        ));
        let v2 = restarted.portable_export(1143, chain.genesis_hash()).unwrap();
        assert_eq!(&v2[..8], n42_twig_core::qmdb_compat::PORTABLE_SNAPSHOT_MAGIC_V2);
        drop(restarted);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Both digests say the same thing about an intact record, and a torn
    /// one matches neither.
    #[test]
    fn a_record_is_accepted_on_either_digest() {
        let payload = b"what a delta serialises to";
        assert!(digest_matches(&crc32fast::hash(payload).to_le_bytes(), payload));
        assert!(digest_matches(&alloy_primitives::keccak256(payload)[..4], payload));
        assert!(!digest_matches(&[0xAB; 4], payload));
    }

    /// A delta log written before 2026-09-22 frames its records with the
    /// first four bytes of a keccak. A node that upgrades has to replay it:
    /// rejecting it would drop every block since the checkpoint, leave the
    /// forest behind the database head, and refuse to start.
    #[test]
    fn replay_applies_branch_rewinds_instead_of_treating_them_as_checkpoint_coverage() {
        use n42_twig_core::qmdb_compat::{QmdbEntrySnapshot, QmdbSnapshot};
        let entry = |key, value| QmdbEntrySnapshot::new([key; 32], vec![value], true);
        let checkpoint = ForestSnapshot {
            version: ForestSnapshot::VERSION, head_number: 1, head_hash: B256::repeat_byte(1),
            tree: QmdbSnapshot { next_slot: 2, entries: vec![entry(1, 1), entry(2, 1)], dead_twigs: Vec::new() },
        };
        let delta = |number, hash, base, appended: Vec<QmdbEntrySnapshot>, changed| ForestDelta {
            version: ForestDelta::VERSION, head_number: number, head_hash: B256::repeat_byte(hash),
            base_next_slot: base, next_slot: base + appended.len() as u64, appended, changed,
        };
        let old = delta(2, 2, 2, vec![entry(1, 2), entry(3, 2)], vec![(0, false)]);
        let rewind = delta(1, 3, 2, vec![], vec![(0, true)]);
        let replacement = delta(2, 4, 2, vec![entry(3, 3), entry(1, 3)], vec![(0, false)]);
        let next = delta(3, 5, 4, vec![entry(3, 4)], vec![(2, false)]);
        let dir = scratch("replay-rewind");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(DELTA_LOG_FILE);
        let bytes: Vec<_> = [&old, &rewind, &replacement, &next].into_iter()
            .flat_map(|delta| frame_delta(delta).unwrap()).collect();
        std::fs::write(&path, &bytes).unwrap();
        let (replayed, good) = replay_delta_log(&path, checkpoint.clone(), Some(next.head_hash)).unwrap();
        let mut expected = checkpoint;
        for delta in [&rewind, &replacement, &next] { expected.apply_delta(delta).unwrap(); }
        assert_eq!(replayed.tree, expected.tree);
        assert_eq!(good, bytes.len() as u64);
        assert_eq!(QmdbForest::from_snapshot(&replayed).unwrap().root(), QmdbForest::from_snapshot(&expected).unwrap().root());

        // A replacement at the checkpoint height must also be applied when
        // it is the first record; height alone is never coverage evidence.
        let mut covered = expected;
        let rewrite = delta(3, 6, 4, vec![entry(4, 9)], vec![(2, false)]);
        let bytes = frame_delta(&rewrite).unwrap();
        std::fs::write(&path, &bytes).unwrap();
        let (replayed, _) = replay_delta_log(&path, covered.clone(), Some(rewrite.head_hash)).unwrap();
        covered.apply_delta(&rewrite).unwrap();
        assert_eq!(replayed.tree, covered.tree);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_keccak_framed_delta_log_still_replays() {
        let dir = scratch("keccak-log");
        std::fs::create_dir_all(&dir).unwrap();
        let ckpt = ForestCheckpoint {
            version: ForestCheckpoint::VERSION,
            head_number: 1,
            head_hash: B256::repeat_byte(1),
            next_slot: 128,
            active: vec![u64::MAX, u64::MAX],
            relocated_len: 0,
        };
        let delta = ForestDelta {
            version: ForestDelta::VERSION,
            head_number: 2,
            head_hash: B256::repeat_byte(2),
            base_next_slot: 128,
            next_slot: 200,
            appended: Vec::new(),
            changed: vec![(7, false)],
        };
        let payload = bincode::serialize(&delta).unwrap();
        let mut record = Vec::new();
        record.extend_from_slice(&(payload.len() as u64).to_le_bytes());
        record.extend_from_slice(&alloy_primitives::keccak256(&payload)[..4]);
        record.extend_from_slice(&payload);
        let path = dir.join(DELTA_LOG_FILE);
        std::fs::write(&path, &record).unwrap();

        let (state, good) = replay_delta_log(&path, ckpt, None).unwrap();
        assert_eq!(good, record.len() as u64);
        assert_eq!((state.head_number, state.next_slot), (2, 200));
        assert!(!state.active[0] & (1 << 7) != 0, "the delta's retirement landed");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A datadir written in heap mode (a version-1 checkpoint with every
    /// entry) starts in file mode by writing the entry file once.
    #[test]
    fn a_version_1_checkpoint_migrates_to_the_entry_file() {
        let chain = qmdb_chain();
        let dir = scratch("migrate");
        let heap = QmdbNodeState::new_with_entry_file(chain.clone(), &dir, false);
        heap.initialize((0, chain.genesis_hash())).unwrap();
        let mut parent = chain.genesis_hash();
        let mut root = B256::ZERO;
        for number in 1..=12 {
            let (hash, r) = advance(&heap, number, parent);
            parent = hash;
            root = r;
        }
        heap.wait_for_compaction();
        assert!(heap.snapshot_path().exists());
        drop(heap);

        let file = QmdbNodeState::new_with_entry_file(chain.clone(), &dir, true);
        file.initialize((12, parent)).unwrap();
        assert_eq!(file.state_root(), root);
        assert!(file.ckpt_path().exists() && file.entry_file_path().exists());
        assert!(!file.snapshot_path().exists(), "the version-1 checkpoint is folded into the file");
        let (hash13, root13) = advance(&file, 13, parent);
        drop(file);
        let again = QmdbNodeState::new_with_entry_file(chain, &dir, true);
        again.initialize((13, hash13)).unwrap();
        assert_eq!(again.state_root(), root13);
    }

    #[test]
    fn a_database_past_genesis_with_no_snapshot_cannot_start() {
        let chain = qmdb_chain();
        let state = QmdbNodeState::new(chain, scratch("no-snapshot"));
        assert!(matches!(
            state.initialize((7, B256::repeat_byte(0x77))),
            Err(NodeStateError::NoSnapshot { head_number: 7, .. })
        ));
    }

    #[test]
    fn a_block_whose_header_disagrees_gets_no_tree() {
        let chain = qmdb_chain();
        let state = QmdbNodeState::new(chain.clone(), scratch("mismatch"));
        let genesis_hash = chain.genesis_hash();
        state.initialize((0, genesis_hash)).unwrap();

        let bad = B256::repeat_byte(0xBB);
        let computed = state
            .validate_block(genesis_hash, bad, 1, &BlockChanges::new(), B256::repeat_byte(0xEE))
            .unwrap();
        assert_ne!(computed, B256::repeat_byte(0xEE), "the real root is reported");
        assert!(state.root_of(&bad).is_none(), "but the invalid block leaves no tree");
        assert!(matches!(
            state.on_canonical(bad),
            Err(NodeStateError::State(StateError::UnknownBlock(_)))
        ));
    }

    /// The read view answers at the persisted block exactly: every account and
    /// slot of a random chain, read at the last three persisted blocks, is that
    /// block's state; a reader ahead of it is declined; a sibling at the tip
    /// leaves it valid; a revert below its head invalidates it.
    #[test]
    fn the_read_view_answers_at_the_persisted_block_and_declines_otherwise() {
        use alloy_primitives::{keccak256, Address, KECCAK256_EMPTY, U256};
        use n42_qmdb_state::AccountState;
        use reth_primitives_traits::Account;
        use std::collections::BTreeMap;

        type World = (BTreeMap<Address, AccountState>, BTreeMap<(Address, B256), U256>);
        let chain = qmdb_chain();
        let state = QmdbNodeState::new_with_entry_file(chain.clone(), scratch("read-view"), true);
        state.set_read_view_wanted(true);
        state.initialize((0, chain.genesis_hash())).unwrap();
        let view = state.read_view().expect("the view is built at initialisation");

        let addresses: Vec<Address> = (1..=40u8).map(Address::with_last_byte).collect();
        let slots: Vec<B256> = (0..6u8).map(B256::with_last_byte).collect();
        let mut world: World = Default::default();
        world.0.insert(Address::with_last_byte(1), AccountState { nonce: 0, balance: U256::from(100), code_hash: KECCAK256_EMPTY });
        let mut worlds = vec![world.clone()];
        let mut hashes = vec![chain.genesis_hash()];
        let mut seed = 0x1234_5678_u64;
        let mut next = move || {
            seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
            seed >> 33
        };
        let check = |worlds: &[World], at: usize| {
            let world = &worlds[at];
            for address in &addresses {
                let expected = world.0.get(address).map(|s| Account {
                    nonce: s.nonce,
                    balance: s.balance,
                    bytecode_hash: (s.code_hash != KECCAK256_EMPTY).then_some(s.code_hash),
                });
                assert_eq!(view.account(address, at as u64), Some(expected), "account {address} at {at}");
                for slot in &slots {
                    let expected = world.1.get(&(*address, *slot)).copied();
                    assert_eq!(view.storage(address, slot, at as u64), Some(expected), "slot {slot} of {address} at {at}");
                }
            }
        };
        let mut random_block = |world: &mut World| {
            let mut changes = BlockChanges::new();
            for _ in 0..12 {
                let address = addresses[(next() % 40) as usize];
                match next() % 6 {
                    0 => {
                        changes.delete_account(address);
                        world.0.remove(&address);
                    }
                    1..=3 => {
                        let account = AccountState {
                            nonce: next() % 5,
                            balance: U256::from(next() % 1000 + 1),
                            code_hash: if next() % 4 == 0 { B256::repeat_byte(7) } else { KECCAK256_EMPTY },
                        };
                        changes.set_account(address, account);
                        world.0.insert(address, account);
                    }
                    _ => {
                        let slot = slots[(next() % 6) as usize];
                        let value = U256::from(next() % 3);
                        changes.set_storage(address, slot, value);
                        if value.is_zero() {
                            world.1.remove(&(address, slot));
                        } else {
                            world.1.insert((address, slot), value);
                        }
                    }
                }
            }
            changes
        };

        for n in 1..=30usize {
            let changes = random_block(&mut world);
            let parent = hashes[n - 1];
            let hash = keccak256((n as u64).to_be_bytes());
            let root = state.compute(parent, &changes).unwrap().root;
            state.validate_block(parent, hash, n as u64, &changes, root).unwrap();
            state.on_canonical(hash).unwrap();
            hashes.push(hash);
            worlds.push(world.clone());
            if n >= 3 {
                let persisted = n - 3;
                state.on_persisted(&[(persisted as u64, hashes[persisted])]);
                assert_eq!(view.head(), (persisted as u64, hashes[persisted]));
                for at in persisted.saturating_sub(2)..=persisted {
                    check(&worlds, at);
                }
                assert_eq!(view.account(&addresses[0], persisted as u64 + 1), None, "a reader ahead of the view is declined");
            }
        }

        // A sibling of the tip (not persisted) moves the tree off block 30.
        let mut sibling_world = worlds[29].clone();
        let sibling = random_block(&mut sibling_world);
        let sibling_hash = B256::repeat_byte(0xEE);
        let root = state.compute(hashes[29], &sibling).unwrap().root;
        state.validate_block(hashes[29], sibling_hash, 30, &sibling, root).unwrap();
        assert!(view.is_valid(), "the tree cut only records above the view");
        check(&worlds, 27);

        // A computation on block 26 reverts persisted block 27 on the tree: the
        // view steps back to 26 before the cut instead of being invalidated.
        state.compute(hashes[26], &BlockChanges::new()).unwrap();
        assert!(view.is_valid(), "the view stepped back through its journals");
        assert_eq!(view.head(), (26, hashes[26]));
        for at in 24..=26 {
            check(&worlds, at);
        }
        assert_eq!(view.account(&addresses[0], 27), None, "above the view's head");
    }

    /// A database persisting further behind the head than the forest's
    /// retention depth (16) leaves the view valid: the records of the blocks it
    /// has not persisted are kept for the view (loop156 V1: 17-18 behind
    /// invalidated it on every node), up to the reader keep cap, past which the
    /// view is invalidated as before. That cap is 64 by default and 1024 with
    /// the hashed tables off, where losing the view costs the node every read
    /// it can no longer answer (loop183 V2a): a database 110 blocks behind
    /// invalidates the view at 64 and leaves it answering at 1024.
    #[test]
    fn the_read_view_follows_a_database_behind_the_retention_depth() {
        use alloy_primitives::{keccak256, Address, KECCAK256_EMPTY, U256};
        use n42_qmdb_state::AccountState;
        use reth_primitives_traits::Account;

        // Runs the same database-behind-the-head story under `cap`, and
        // returns whether the view survived it.
        let leg = |name: &str, cap: u64| -> bool {
            let chain = qmdb_chain();
            let state = QmdbNodeState::new_with_entry_file(chain.clone(), scratch(name), true);
            state.set_read_view_wanted(true);
            state.set_reader_keep_cap(cap);
            state.initialize((0, chain.genesis_hash())).unwrap();
            let view = state.read_view().expect("the view is built at initialisation");
            let extend = |hashes: &mut Vec<B256>, to: usize| {
                for n in hashes.len()..=to {
                    let mut changes = BlockChanges::new();
                    changes.set_account(
                        Address::with_last_byte((n % 40) as u8 + 1),
                        AccountState { nonce: n as u64, balance: U256::from(n), code_hash: KECCAK256_EMPTY },
                    );
                    let parent = hashes[n - 1];
                    let hash = keccak256((n as u64).to_be_bytes());
                    let root = state.compute(parent, &changes).unwrap().root;
                    state.validate_block(parent, hash, n as u64, &changes, root).unwrap();
                    state.on_canonical(hash).unwrap();
                    hashes.push(hash);
                }
            };
            let mut hashes = vec![chain.genesis_hash()];

            // 40 blocks canonical before the database persists any: 39 past a depth of 16.
            extend(&mut hashes, 40);
            let persisted: Vec<(u64, B256)> = (1..=40).map(|n| (n as u64, hashes[n])).collect();
            state.on_persisted(&persisted);
            assert!(view.is_valid(), "the records the view needed were kept");
            assert_eq!(view.head(), (40, hashes[40]));
            assert_eq!(
                view.account(&Address::with_last_byte(1), 40),
                Some(Some(Account { nonce: 40, balance: U256::from(40), bytecode_hash: None }))
            );

            // 70 more before the next persistence: past a cap of 64, within one of 1024.
            extend(&mut hashes, 110);
            let persisted: Vec<(u64, B256)> = (41..=110).map(|n| (n as u64, hashes[n])).collect();
            state.on_persisted(&persisted);
            if view.is_valid() {
                assert_eq!(view.head(), (110, hashes[110]));
                assert_eq!(
                    view.account(&Address::with_last_byte(110 % 40 + 1), 110),
                    Some(Some(Account { nonce: 110, balance: U256::from(110), bytecode_hash: None })),
                    "and it still answers at its head",
                );
            }
            view.is_valid()
        };

        assert!(
            !leg("read-view-behind", n42_qmdb_state::READER_KEEP_CAP),
            "a database further behind than the cap invalidates the view",
        );
        assert!(
            leg("read-view-behind-deep", TABLES_OFF_READER_KEEP_CAP),
            "the cap the tables-off mode raises reaches 110 blocks back",
        );
    }

    /// The database unwinding below the view's head steps the view back
    /// through its journals instead of invalidating it, and the view follows
    /// the new branch after; so does a revert the tree makes before the
    /// database unwinds. A cut between a block's floor and its advance still
    /// invalidates the view.
    #[test]
    fn the_read_view_steps_back_through_its_journals() {
        use alloy_primitives::{keccak256, Address, KECCAK256_EMPTY, U256};
        use n42_qmdb_state::AccountState;
        use reth_primitives_traits::Account;

        let chain = qmdb_chain();
        let state = QmdbNodeState::new_with_entry_file(chain.clone(), scratch("read-view-step-back"), true);
        state.set_read_view_wanted(true);
        state.initialize((0, chain.genesis_hash())).unwrap();
        let view = state.read_view().expect("the view is built at initialisation");
        // Block `n` of `branch` sets account `n % 4 + 1` to nonce `n` and balance `branch * 1000 + n`.
        let block = |hashes: &mut Vec<B256>, n: usize, branch: u64| {
            let mut changes = BlockChanges::new();
            changes.set_account(
                Address::with_last_byte((n % 4) as u8 + 1),
                AccountState { nonce: n as u64, balance: U256::from(branch * 1000 + n as u64), code_hash: KECCAK256_EMPTY },
            );
            let parent = hashes[n - 1];
            let hash = keccak256([(n as u64).to_be_bytes(), branch.to_be_bytes()].concat());
            let root = state.compute(parent, &changes).unwrap().root;
            state.validate_block(parent, hash, n as u64, &changes, root).unwrap();
            state.on_canonical(hash).unwrap();
            hashes.truncate(n);
            hashes.push(hash);
        };
        let account = |n: u64, branch: u64| {
            Some(Some(Account { nonce: n, balance: U256::from(branch * 1000 + n), bytecode_hash: None }))
        };
        let address = Address::with_last_byte;
        let mut hashes = vec![chain.genesis_hash()];
        for n in 1..=12 {
            block(&mut hashes, n, 0);
        }
        state.on_persisted(&(1..=10).map(|n| (n as u64, hashes[n])).collect::<Vec<_>>());
        assert_eq!(view.head(), (10, hashes[10]));

        // The database unwinds to 7 before the tree moves.
        state.on_unwound(7);
        assert!(view.is_valid(), "stepped back, not invalidated");
        assert_eq!(view.head(), (7, hashes[7]));
        assert_eq!(view.account(&address(1), 7), account(4, 0));
        assert_eq!(view.account(&address(4), 7), account(7, 0));
        assert_eq!(view.account(&address(4), 5), account(3, 0), "the journals below the head still answer");
        assert_eq!(view.account(&address(1), 8), None, "a reader above the new head is declined");
        // The new branch persists from 8.
        block(&mut hashes, 8, 1);
        state.on_persisted(&[(8, hashes[8])]);
        assert_eq!(view.head(), (8, hashes[8]));
        assert_eq!(view.account(&address(1), 8), account(8, 1));
        assert_eq!(view.account(&address(4), 8), account(7, 0));

        // The tree reverts persisted blocks for a sibling of 10 before the database unwinds.
        for n in 9..=12 {
            block(&mut hashes, n, 1);
        }
        state.on_persisted(&(9..=11).map(|n| (n as u64, hashes[n])).collect::<Vec<_>>());
        assert_eq!(view.head(), (11, hashes[11]));
        block(&mut hashes, 10, 2);
        assert!(view.is_valid(), "the view stepped back before the cut");
        assert_eq!(view.head(), (9, hashes[9]));
        assert_eq!(view.account(&address(2), 9), account(9, 1));
        assert_eq!(view.account(&address(3), 10), None, "above the view's head");
        state.on_unwound(9);
        state.on_persisted(&[(10, hashes[10])]);
        assert_eq!(view.head(), (10, hashes[10]));
        assert_eq!(view.account(&address(3), 10), account(10, 2));
        assert_eq!(view.account(&address(2), 10), account(9, 1));

        // A block whose floor went up, then a cut of its records, then its advance.
        for n in 11..=13 {
            block(&mut hashes, n, 2);
        }
        state.on_persisted(&[(11, hashes[11])]);
        let old_twelve = hashes[12];
        let changes = state
            .with_forest("test", |forest| {
                forest.flush_entries_for_sync()?;
                Ok(forest.block_changes(&old_twelve))
            })
            .unwrap()
            .expect("block 12's records");
        let raised = view.raise_floor(&changes);
        block(&mut hashes, 12, 3);
        assert!(view.is_valid(), "the cut took only the records of the block not advanced yet");
        view.advance(12, old_twelve, &changes, raised);
        assert!(!view.is_valid(), "a cut between the floor and the advance invalidates the view");
    }

    /// An unwind whose commit waits (for the database's readers) while the
    /// canonical head runs more than the retention depth (16) ahead on the new
    /// branch: the forest keeps the new branch's records from the unwound
    /// block on only once it is told the unwind is under way
    /// (`on_unwinding`, called before the commit). Without it the keep stood
    /// past the old head until the commit, the records of the view's next
    /// blocks were cut, and the next persistence invalidated the view.
    #[test]
    fn an_unwind_keeps_the_new_branch_records_before_it_commits() {
        use alloy_primitives::{keccak256, Address, KECCAK256_EMPTY, U256};
        use n42_qmdb_state::AccountState;

        let leg = |name: &str, told_early: bool| -> bool {
            let chain = qmdb_chain();
            let state = QmdbNodeState::new_with_entry_file(chain.clone(), scratch(name), true);
            state.set_read_view_wanted(true);
            state.initialize((0, chain.genesis_hash())).unwrap();
            let view = state.read_view().expect("the view is built at initialisation");
            let block = |hashes: &mut Vec<B256>, n: usize, branch: u64| {
                let mut changes = BlockChanges::new();
                changes.set_account(
                    Address::with_last_byte((n % 4) as u8 + 1),
                    AccountState { nonce: n as u64, balance: U256::from(branch * 1000 + n as u64), code_hash: KECCAK256_EMPTY },
                );
                let parent = hashes[n - 1];
                let hash = keccak256([(n as u64).to_be_bytes(), branch.to_be_bytes()].concat());
                let root = state.compute(parent, &changes).unwrap().root;
                state.validate_block(parent, hash, n as u64, &changes, root).unwrap();
                state.on_canonical(hash).unwrap();
                hashes.truncate(n);
                hashes.push(hash);
            };
            let mut hashes = vec![chain.genesis_hash()];
            for n in 1..=10 {
                block(&mut hashes, n, 0);
            }
            state.on_persisted(&(1..=10).map(|n| (n as u64, hashes[n])).collect::<Vec<_>>());
            assert_eq!(view.head(), (10, hashes[10]));

            // The database unwinds to 7; its commit waits while the new branch
            // runs to 30, 22 blocks past 8.
            if told_early {
                state.on_unwinding(7);
            }
            for n in 8..=30 {
                block(&mut hashes, n, 1);
            }
            // The commit, then the new branch's first persistence batch.
            state.on_unwound(7);
            state.on_persisted(&(8..=12).map(|n| (n as u64, hashes[n])).collect::<Vec<_>>());
            view.is_valid() && view.head() == (12, hashes[12])
        };
        assert!(!leg("unwind-keep-late", false), "kept only from the commit, the records were cut");
        assert!(leg("unwind-keep-early", true), "kept from the unwind's start, the view follows the new branch");
    }

    /// A delta log appended from its start (just created) and a rotated
    /// segment have their directory synced; the sync itself works on a path
    /// with no directory part too.
    #[test]
    fn a_fresh_delta_log_syncs_its_directory() {
        let dir = scratch("dir-sync");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(DELTA_LOG_FILE);
        let delta = ForestDelta {
            version: ForestDelta::VERSION,
            head_number: 1,
            head_hash: B256::repeat_byte(1),
            base_next_slot: 0,
            next_slot: 0,
            appended: Vec::new(),
            changed: Vec::new(),
        };
        let written = append_delta(&path, 0, &delta).unwrap();
        assert_eq!(std::fs::metadata(&path).unwrap().len(), written);
        let again = append_delta(&path, written, &delta).unwrap();
        assert!(again > written);
        sync_parent_dir(&path).unwrap();
        sync_parent_dir(Path::new("no-directory-part")).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// What one history test chain recorded at every height: the block, the
    /// root after it, and the head proof of account 7 (account 1 at genesis)
    /// then.
    struct Recorded {
        hash: B256,
        root: B256,
        proof7: n42_twig_core::qmdb_compat::QmdbProof,
    }

    fn history_key(number: u64) -> [u8; 32] {
        use alloy_primitives::{Address, U256};
        n42_twig_core::qmdb_compat::gov5_account_key(&Address::from_word(B256::from(U256::from(number))).0 .0)
    }

    fn history_grow(state: &QmdbNodeState, chain: &mut Vec<Recorded>, to: u64) {
        use alloy_primitives::{Address, U256};
        for number in chain.len() as u64..=to {
            let (hash, root) = advance(state, number, chain.last().unwrap().hash);
            let (proof7, head_root) =
                state.prove_with_root(Address::from_word(B256::from(U256::from(7u64))), None).unwrap().unwrap();
            assert_eq!(head_root, root);
            chain.push(Recorded { hash, root, proof7 });
        }
    }

    fn history_chain(state: &QmdbNodeState, chain: &Arc<ChainSpec>, to: u64) -> Vec<Recorded> {
        let mut out = vec![Recorded {
            hash: chain.genesis_hash(),
            root: chain.genesis_header.state_root,
            proof7: state.prove_with_root(alloy_primitives::Address::with_last_byte(1), None).unwrap().unwrap().0,
        }];
        history_grow(state, &mut out, to);
        out
    }

    /// Every height history holds proves the keys it had, against that
    /// height's root, byte-identical to the head proof cut then; absent keys
    /// come back without a proof; a wrong root is refused.
    fn check_heights(state: &QmdbNodeState, chain: &[Recorded], heights: impl IntoIterator<Item = u64>) {
        for n in heights {
            let at = &chain[n as usize];
            let keys = [history_key(7), history_key(n.max(1)), history_key(n + 1), history_key(1)];
            let proof = state.prove_historical((n, at.hash), at.root, &keys).unwrap_or_else(|e| panic!("block {n}: {e}"));
            assert_eq!(proof.root, at.root);
            // Account 7 is rewritten from block 1 on.
            match &proof.keys[0].proof {
                Some(p) => {
                    assert!(n >= 1, "account 7 does not exist at genesis");
                    assert!(p.verify_for_key(&at.root.0, &keys[0]));
                    assert_eq!(p.encode().unwrap(), at.proof7.encode().unwrap(), "block {n}: the historical proof is the head proof of then");
                }
                None => assert_eq!(n, 0),
            }
            // The account block n created exists at n (block 0: genesis account 1).
            let created = proof.keys[1].proof.as_ref().unwrap_or_else(|| panic!("block {n}: the account created at it"));
            assert!(created.verify_for_key(&at.root.0, &keys[1]));
            // The next block's account does not exist yet (7 aside).
            if n + 1 != 7 && n != 0 {
                assert!(proof.keys[2].proof.is_none(), "block {n}: the account of block {} is not there yet", n + 1);
            }
            // Account 1: the genesis alloc's, rewritten at block 1.
            let one = proof.keys[3].proof.as_ref().expect("account 1 exists from genesis");
            assert!(one.verify_for_key(&at.root.0, &keys[3]));
            if n == 0 {
                assert_eq!(one.encode().unwrap(), at.proof7.encode().unwrap(), "the genesis proof is the head proof at genesis");
            }
            let wrong = state.prove_historical((n, at.hash), B256::repeat_byte(0x5A), &keys[..1]);
            assert!(matches!(wrong, Err(crate::history::HistoryError::RootMismatch { .. })), "block {n}: {wrong:?}");
        }
    }

    fn copied(chain: &[Recorded]) -> Vec<Recorded> {
        chain.iter().map(|r| Recorded { hash: r.hash, root: r.root, proof7: r.proof7.clone() }).collect()
    }

    #[test]
    fn history_proves_every_kept_height_and_survives_a_restart_and_an_unwind() {
        use crate::history::{HistoryError, HistoryMode};
        let chain = qmdb_chain();
        let dir = scratch("history-all");
        let state = QmdbNodeState::new_with_entry_file(chain.clone(), &dir, true);
        state.set_history_mode(HistoryMode::All);
        state.initialize((0, chain.genesis_hash())).unwrap();
        let recorded = history_chain(&state, &chain, 40);
        assert_eq!(state.history().unwrap().range(), (0, 40));
        check_heights(&state, &recorded, [0, 1, 2, 6, 7, 8, 19, 33, 39, 40]);
        assert!(matches!(
            state.prove_historical((12, B256::repeat_byte(1)), recorded[12].root, &[history_key(7)]),
            Err(HistoryError::NotRecorded { .. })
        ));
        state.wait_for_compaction();
        drop(state);

        // A restart keeps every height.
        let restarted = QmdbNodeState::new_with_entry_file(chain.clone(), &dir, true);
        restarted.set_history_mode(HistoryMode::All);
        restarted.initialize((40, recorded[40].hash)).unwrap();
        assert_eq!(restarted.history().unwrap().range(), (0, 40));
        check_heights(&restarted, &recorded, [0, 3, 21, 40]);
        restarted.wait_for_compaction();
        drop(restarted);

        // The database restarts lower (an unwind): history is cut there and
        // the heights above it come back as not recorded yet.
        let unwound = QmdbNodeState::new_with_entry_file(chain.clone(), &dir, true);
        unwound.set_history_mode(HistoryMode::All);
        unwound.initialize((30, recorded[30].hash)).unwrap();
        assert_eq!(unwound.history().unwrap().range(), (0, 30));
        assert!(matches!(
            unwound.prove_historical((35, recorded[35].hash), recorded[35].root, &[history_key(7)]),
            Err(HistoryError::NotYet { requested: 35, latest: 30 })
        ));
        check_heights(&unwound, &recorded, [0, 15, 30]);
        // The chain grows again from there, and the new heights are proved.
        let mut regrown = copied(&recorded[..=30]);
        history_grow(&unwound, &mut regrown, 36);
        check_heights(&unwound, &regrown, [29, 31, 36]);
        // And an unwind notified while running cuts it too.
        unwound.on_unwound(33);
        assert_eq!(unwound.history().unwrap().range(), (0, 33));
        unwound.wait_for_compaction();
        drop(unwound);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn history_keeps_the_last_blocks_and_reports_the_rest_as_pruned() {
        use crate::history::{HistoryError, HistoryMode};
        let chain = qmdb_chain();
        let dir = scratch("history-keep");
        let state = QmdbNodeState::new_with_entry_file(chain.clone(), &dir, true);
        state.set_history_mode(HistoryMode::Keep(8));
        state.initialize((0, chain.genesis_hash())).unwrap();
        let recorded = history_chain(&state, &chain, 40);
        // Pruning runs in the background.
        state.history().unwrap().sync();
        let (earliest, latest) = state.history().unwrap().range();
        assert_eq!(latest, 40);
        assert!((40 - 8 - 16..=40 - 8).contains(&earliest), "earliest {earliest}");
        let below = earliest as usize - 1;
        assert!(matches!(
            state.prove_historical((below as u64, recorded[below].hash), recorded[below].root, &[history_key(7)]),
            Err(HistoryError::Pruned { earliest: e, .. }) if e == earliest
        ));
        check_heights(&state, &recorded, [earliest, earliest + 1, 39, 40]);
        state.wait_for_compaction();
        drop(state);
        // A restart keeps the pruned base.
        let restarted = QmdbNodeState::new_with_entry_file(chain.clone(), &dir, true);
        restarted.set_history_mode(HistoryMode::Keep(8));
        restarted.initialize((40, recorded[40].hash)).unwrap();
        restarted.history().unwrap().sync();
        assert_eq!(restarted.history().unwrap().range(), (earliest, 40));
        check_heights(&restarted, &recorded, [earliest, 40]);
        restarted.wait_for_compaction();
        drop(restarted);
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn wide_addr(n: u64) -> alloy_primitives::Address {
        alloy_primitives::Address::from_word(B256::from(alloy_primitives::U256::from(n)))
    }

    /// A block that creates 150 accounts, rewrites account 7 and ten of the
    /// previous block's accounts and deletes one of them: blocks cross twig
    /// boundaries and retire slots in older twigs. `salt` makes a sibling.
    fn wide_block(state: &QmdbNodeState, number: u64, parent: B256, salt: u64, canonical: bool) -> (B256, B256) {
        use alloy_primitives::U256;
        use n42_qmdb_state::AccountState;
        let mut changes = BlockChanges::new();
        let account = |nonce: u64, balance: u64| AccountState { nonce, balance: U256::from(balance), code_hash: B256::ZERO };
        for i in 0..150 {
            changes.set_account(wide_addr(number * 1000 + i), account(number + salt, i));
        }
        changes.set_account(wide_addr(7), account(number, number * 3 + salt));
        if number > 1 {
            for i in 0..10 {
                changes.set_account(wide_addr((number - 1) * 1000 + i), account(100 + number + salt, i));
            }
            changes.delete_account(wide_addr((number - 1) * 1000 + 20));
        }
        let hash = B256::from((U256::from(number) << 64) | U256::from(salt));
        let prepared = state.compute(parent, &changes).unwrap();
        let root = prepared.root;
        state.insert(hash, number, prepared).unwrap();
        if canonical {
            state.on_canonical(hash).unwrap();
        }
        (hash, root)
    }

    fn wide_probe() -> Vec<alloy_primitives::Address> {
        [1, 7, 3000, 3005, 3020, 10_001, 25_003, 38_020, 39_000, 41_002, 999_999_999]
            .into_iter()
            .map(|n| if n == 1 { alloy_primitives::Address::with_last_byte(1) } else { wide_addr(n) })
            .collect()
    }

    /// One height: its block, root, and the head proof (encoded) of every
    /// probed account then (`None`: no leaf).
    struct Snap {
        number: u64,
        hash: B256,
        root: B256,
        proofs: Vec<Option<Vec<u8>>>,
    }

    fn snap(state: &QmdbNodeState, number: u64, hash: B256, root: B256) -> Snap {
        let proofs = wide_probe()
            .into_iter()
            .map(|address| {
                state.prove_with_root(address, None).unwrap().map(|(proof, at)| {
                    assert_eq!(at, root);
                    proof.encode().unwrap()
                })
            })
            .collect();
        Snap { number, hash, root, proofs }
    }

    /// Every probed account at each height is what the head said then: the
    /// same proof bytes, or no proof.
    fn check_snaps(state: &QmdbNodeState, snaps: &[Snap], heights: impl IntoIterator<Item = u64>) {
        let keys: Vec<[u8; 32]> =
            wide_probe().iter().map(|a| n42_twig_core::qmdb_compat::gov5_account_key(&a.0 .0)).collect();
        for n in heights {
            let at = snaps.iter().find(|s| s.number == n).unwrap();
            let got = state.prove_historical((n, at.hash), at.root, &keys).unwrap_or_else(|e| panic!("block {n}: {e}"));
            assert_eq!(got.root, at.root);
            for (i, (answer, want)) in got.keys.iter().zip(&at.proofs).enumerate() {
                assert_eq!(answer.proof.as_ref().map(|p| p.encode().unwrap()), *want, "block {n}, probe {i}");
            }
        }
    }

    fn grow_wide(state: &QmdbNodeState, snaps: &mut Vec<Snap>, to: u64, salt: u64) {
        for number in snaps.last().unwrap().number + 1..=to {
            let (hash, root) = wide_block(state, number, snaps.last().unwrap().hash, salt, true);
            snaps.push(snap(state, number, hash, root));
        }
    }

    fn wide_state(chain: &Arc<ChainSpec>, dir: &Path, config: crate::history::HistoryConfig) -> QmdbNodeState {
        let state = QmdbNodeState::new_with_entry_file(chain.clone(), dir, true);
        state.set_history_mode(config.mode);
        state.set_history_config(config);
        state
    }

    /// Snapshots every few blocks: every height is still proved byte-for-byte
    /// as the head proved it then, across twig boundaries; a request reads at
    /// most the deltas since the snapshot before it (and is refused past its
    /// budget); records lost between `forest.log` and history (a kill between
    /// the two appends) are caught up from `forest.log` at the next start; an
    /// unwind cuts the records and the leaf-root cache, and the branch grown
    /// on top is proved; a branch switch at the head keeps the heights below
    /// it provable.
    #[test]
    fn history_snapshots_bound_requests_and_survive_twigs_lost_tails_unwinds_and_branch_switches() {
        use crate::history::{HistoryConfig, HistoryError, HistoryMode};
        let chain = qmdb_chain();
        let dir = scratch("history-wide");
        let config = HistoryConfig { snapshot_blocks: 5, ..HistoryConfig::new(HistoryMode::All) };
        let state = wide_state(&chain, &dir, config);
        state.initialize((0, chain.genesis_hash())).unwrap();
        let mut snaps = vec![snap(&state, 0, chain.genesis_hash(), chain.genesis_header.state_root)];
        grow_wide(&state, &mut snaps, 42, 0);
        let history = state.history().unwrap();
        history.sync();
        let (segments, with_snapshot) = history.segments();
        assert_eq!(segments, 9, "a segment every five blocks, the last one open");
        assert_eq!(with_snapshot, segments, "every segment's snapshot is written in the background");
        let twigs = std::fs::metadata(dir.join(crate::history::HISTORY_DIR).join("twigs.idx")).unwrap().len();
        assert!(twigs >= 3 * 32 && twigs % 32 == 0, "the leaf roots of the full twigs are cached: {twigs}");
        check_snaps(&state, &snaps, [0, 1, 3, 4, 5, 6, 9, 10, 11, 20, 33, 39, 40, 41, 42]);
        drop(history);
        state.wait_for_compaction();
        drop(state);

        // A budget of one byte: only heights a snapshot stands at are served.
        let tight = wide_state(&chain, &dir, HistoryConfig { budget_bytes: 1, ..config });
        tight.initialize((42, snaps[42].hash)).unwrap();
        check_snaps(&tight, &snaps, [0, 10, 35, 40]);
        let keys = [history_key(7)];
        assert!(matches!(
            tight.prove_historical((12, snaps[12].hash), snaps[12].root, &keys),
            Err(HistoryError::Budget { requested: 12, .. })
        ));
        tight.history().unwrap().sync();
        tight.wait_for_compaction();
        drop(tight);

        // A kill after `forest.log` took blocks 41 and 42 but before history
        // did: the open segment loses them; the next start catches up.
        let history_dir = dir.join(crate::history::HISTORY_DIR);
        for ext in ["log", "idx"] {
            let path = history_dir.join(format!("seg-{:020}.{ext}", 40));
            assert!(std::fs::metadata(&path).unwrap().len() > 0, "{}", path.display());
            std::fs::OpenOptions::new().write(true).open(&path).unwrap().set_len(0).unwrap();
        }
        let restarted = wide_state(&chain, &dir, config);
        restarted.initialize((42, snaps[42].hash)).unwrap();
        assert_eq!(restarted.history().unwrap().range(), (0, 42), "caught up from forest.log, nothing discarded");
        check_snaps(&restarted, &snaps, [2, 40, 41, 42]);

        // A branch switch at the head: 43 is replaced by a sibling; the
        // heights below it stay provable, the replaced block is not recorded.
        grow_wide(&restarted, &mut snaps, 43, 0);
        let (hash, root) = wide_block(&restarted, 43, snaps[42].hash, 7, true);
        let old = snaps.pop().unwrap();
        snaps.push(snap(&restarted, 43, hash, root));
        assert_eq!(restarted.history().unwrap().range(), (0, 43));
        check_snaps(&restarted, &snaps, [0, 39, 41, 42, 43]);
        assert!(matches!(
            restarted.prove_historical((43, old.hash), old.root, &keys),
            Err(HistoryError::NotRecorded { number: 43, .. })
        ));
        restarted.history().unwrap().sync();
        restarted.wait_for_compaction();
        drop(restarted);

        // The database restarts lower (an unwind): the records above it and
        // the leaf roots of the twigs re-appended from there are cut; a
        // different branch grows on top and is proved.
        let unwound = wide_state(&chain, &dir, config);
        unwound.initialize((17, snaps[17].hash)).unwrap();
        assert_eq!(unwound.history().unwrap().range(), (0, 17));
        snaps.truncate(18);
        grow_wide(&unwound, &mut snaps, 30, 1);
        unwound.history().unwrap().sync();
        check_snaps(&unwound, &snaps, [0, 16, 17, 18, 22, 25, 29, 30]);
        unwound.wait_for_compaction();
        drop(unwound);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn history_enabled_late_starts_at_the_head_and_refuses_what_it_cannot_honour() {
        use crate::history::{HistoryError, HistoryMode};
        let chain = qmdb_chain();
        let dir = scratch("history-late");
        let state = QmdbNodeState::new_with_entry_file(chain.clone(), &dir, true);
        state.set_history_mode(HistoryMode::Off);
        state.initialize((0, chain.genesis_hash())).unwrap();
        assert!(state.history().is_none());
        assert!(matches!(state.prove_historical((0, chain.genesis_hash()), B256::ZERO, &[]), Err(HistoryError::Disabled)));
        let recorded = history_chain(&state, &chain, 12);
        state.wait_for_compaction();
        drop(state);
        assert!(!dir.join(crate::history::HISTORY_DIR).exists(), "history off writes nothing");

        let late = QmdbNodeState::new_with_entry_file(chain.clone(), &dir, true);
        late.set_history_mode(HistoryMode::All);
        late.initialize((12, recorded[12].hash)).unwrap();
        assert_eq!(late.history().unwrap().range(), (12, 12));
        assert!(matches!(
            late.prove_historical((5, recorded[5].hash), recorded[5].root, &[history_key(7)]),
            Err(HistoryError::Pruned { requested: 5, earliest: 12 })
        ));
        // A base that is not genesis: keys untouched since are found through
        // the live tree, keys changed since through their retirements.
        let mut grown = copied(&recorded);
        history_grow(&late, &mut grown, 20);
        check_heights(&late, &grown, [12, 13, 17, 20]);

        // The live tree runs ahead of history: block 21, not persisted,
        // rewrites account 1 (whose slot predates the base). Its slot at 13
        // is retired only on the live tree; it is still found there.
        let rewrite_one = |parent: B256, number: u64, nonce: u64| {
            use n42_qmdb_state::AccountState;
            let mut changes = BlockChanges::new();
            changes.set_account(
                alloy_primitives::Address::with_last_byte(1),
                AccountState { nonce, balance: alloy_primitives::U256::from(5u64), code_hash: B256::ZERO },
            );
            let hash = B256::from((alloy_primitives::U256::from(number) << 64) | alloy_primitives::U256::from(nonce));
            let prepared = late.compute(parent, &changes).unwrap();
            late.insert(hash, number, prepared).unwrap();
            hash
        };
        rewrite_one(grown[20].hash, 21, 77);
        let one = history_key(1);
        let live_slot = late.lock_as("test").as_ref().unwrap().live_slot_of(&one);
        let at13 = late.prove_historical((13, grown[13].hash), grown[13].root, &[one]).unwrap();
        let proof = at13.keys[0].proof.as_ref().expect("account 1 existed at 13: never reported absent");
        assert!(proof.verify_for_key(&grown[13].root.0, &one));
        assert_ne!(live_slot, Some(proof.slot), "the live tree moved account 1 past history's head");
        // The live tree on a branch beside history's head (a sibling of 20):
        // what it retired cannot be told apart, so the answer is to retry.
        rewrite_one(grown[19].hash, 20, 78);
        assert!(matches!(
            late.prove_historical((13, grown[13].hash), grown[13].root, &[one]),
            Err(HistoryError::Retry(_))
        ));
        late.wait_for_compaction();
        drop(late);

        // Heap mode cannot keep history; neither can a bad value.
        let heap_dir = scratch("history-heap");
        let heap = QmdbNodeState::new_with_entry_file(chain.clone(), &heap_dir, false);
        heap.set_history_mode(HistoryMode::All);
        assert!(matches!(heap.initialize((0, chain.genesis_hash())), Err(NodeStateError::History(_))));
        assert!(HistoryMode::parse("lots").is_err());
        assert_eq!(HistoryMode::parse("all"), Ok(HistoryMode::All));
        assert_eq!(HistoryMode::parse(" 128 "), Ok(HistoryMode::Keep(128)));
        assert_eq!(HistoryMode::parse("off"), Ok(HistoryMode::Off));
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&heap_dir);
    }
}

#[cfg(test)]
#[path = "node_state_tests.rs"]
mod more_tests;
