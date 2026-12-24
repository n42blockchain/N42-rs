// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! N42: a process-wide reader that can answer latest-state account and storage reads instead of
//! the hashed tables (`docs/QMDB_UPGRADE_PLAN.md`, stage 6).
//!
//! On a QMDB chain the node registers its QMDB read view here at startup. The providers that read
//! `HashedAccounts`/`HashedStorages` as the latest state ask it first, at the version those tables
//! stand at in their read transaction (the `Finish` checkpoint's partial state/trie frontier, or
//! `Finish` itself). `N42_QMDB_READS` chooses what the answer is used for:
//!
//! - `off` (or unset): the reader is not asked;
//! - `verify`: the database answers, the reader's answer is compared and mismatches are counted
//!   and logged;
//! - `on`: the reader answers whenever it can; the database answers what it declines.
//!
//! A reader declines (`None`) whatever it cannot answer exactly. Persistence and unwinds tell it
//! how the tables moved. Nothing here changes behaviour while no reader is registered.
//!
//! `N42_HASHED_TABLES=off` (stage 6c, experimental) stops writing `HashedAccounts`/`HashedStorages`
//! when blocks are persisted: the reader then answers every latest-state read, and a read it
//! declines is an error ([`UnansweredRead`]) rather than a stale table read. The node refuses to
//! start with it unless `N42_QMDB_READS=on` and a reader is registered. Unwinds and restarts still
//! decline (the view is invalidated, or built without journals), so it is for fleet legs, not for
//! a node that must survive either.

use alloc::sync::Arc;
use alloy_eips::BlockNumHash;
use alloy_primitives::{Address, BlockNumber, B256, U256};
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use reth_primitives_traits::Account;
use std::sync::OnceLock;

/// What registered answers are used for (`N42_QMDB_READS`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadsMode {
    /// The reader is not asked.
    Off,
    /// The database answers; the reader's answers are checked against it.
    Verify,
    /// The reader answers what it can.
    On,
}

/// A reader of the latest state at a version.
pub trait N42StateReader: Send + Sync + 'static {
    /// The account at `address` as of block `version`: `None` if the reader cannot answer
    /// exactly, `Some(None)` if the account does not exist.
    fn account(&self, address: &Address, version: BlockNumber) -> Option<Option<Account>>;

    /// The storage slot as of block `version`: `None` if the reader cannot answer exactly,
    /// `Some(None)` for a zero slot.
    fn storage(&self, address: &Address, slot: &B256, version: BlockNumber) -> Option<Option<U256>>;

    /// A hint that the account at `address` will be read soon: the reader may prefetch
    /// what the read will touch first. Changes no answer and no counter, takes no lock
    /// a read would wait on. The default does nothing.
    fn prefetch_account(&self, _address: &Address) {}

    /// Where the reader stands against `version`, for the log line of a read it declined.
    fn describe(&self, _version: BlockNumber) -> alloc::string::String {
        alloc::string::String::new()
    }

    /// The hashed state of `blocks` (ascending) was written, ahead of its commit.
    fn on_state_persisted(&self, blocks: &[BlockNumHash]);

    /// [`Self::on_state_persisted`] that can refuse the batch: an error fails the persistence
    /// batch before its commit, so the database never stands past what the reader has made
    /// durable. This is what persistence calls. The default runs [`Self::on_state_persisted`] and
    /// accepts.
    fn on_state_persisted_checked(&self, blocks: &[BlockNumHash]) -> Result<(), PersistRefused> {
        self.on_state_persisted(blocks);
        Ok(())
    }

    /// The hashed state above `block` was unwound (called once the unwind's transaction has
    /// committed).
    fn on_state_unwound(&self, block: BlockNumber);

    /// The hashed state above `block` is being unwound in a transaction that has not committed
    /// yet; [`Self::on_state_unwound`] follows if it commits. Only what stays harmless when the
    /// transaction rolls back belongs here (keeping what the step back will need). The default
    /// does nothing.
    fn on_state_unwinding(&self, _block: BlockNumber) {}
}

static READER: OnceLock<Arc<dyn N42StateReader>> = OnceLock::new();

/// Whether the hashed state tables are no longer written (`N42_HASHED_TABLES=off`), read once.
pub fn hashed_tables_off() -> bool {
    static OFF: OnceLock<bool> = OnceLock::new();
    *OFF.get_or_init(|| std::env::var("N42_HASHED_TABLES").is_ok_and(|v| v == "off"))
}

/// Why a reader refused a persistence batch ([`N42StateReader::on_state_persisted_checked`]).
#[derive(Debug, Clone)]
pub struct PersistRefused(alloc::string::String);

impl PersistRefused {
    /// The refusal, described.
    pub fn new(why: impl core::fmt::Display) -> Self {
        Self(alloc::format!("{why}"))
    }
}

impl core::fmt::Display for PersistRefused {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "the QMDB reader refused the persistence batch: {}", self.0)
    }
}

impl core::error::Error for PersistRefused {}

/// A latest-state read the reader did not answer while the hashed tables are not written.
#[derive(Debug, Clone)]
pub struct UnansweredRead(alloc::string::String);

impl UnansweredRead {
    /// The read, described.
    pub fn new(what: impl core::fmt::Display) -> Self {
        Self(alloc::format!("{what}"))
    }
}

impl core::fmt::Display for UnansweredRead {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "the QMDB reader did not answer {}, and N42_HASHED_TABLES=off leaves no table to read it from", self.0)
    }
}

impl core::error::Error for UnansweredRead {}

/// The mode, read from `N42_QMDB_READS` once.
pub fn mode() -> ReadsMode {
    static MODE: OnceLock<ReadsMode> = OnceLock::new();
    *MODE.get_or_init(|| match std::env::var("N42_QMDB_READS").as_deref() {
        Ok("on") => ReadsMode::On,
        Ok("verify") => ReadsMode::Verify,
        _ => ReadsMode::Off,
    })
}

/// Registers the process's reader. Returns `false` if one was registered already.
pub fn register(reader: Arc<dyn N42StateReader>) -> bool {
    READER.set(reader).is_ok()
}

/// The registered reader, whatever the mode (persistence and unwinds keep it current).
pub fn registered() -> Option<&'static dyn N42StateReader> {
    READER.get().map(|reader| reader.as_ref())
}

/// Whether the state is QMDB's: a reader is registered, as it is on every initialised QMDB
/// node (`n42_qmdb_reth::register_state_reader`). The Merkle-Patricia trie tables
/// (`AccountsTrie` / `StoragesTrie`) are then not maintained -- the state root is the forest's,
/// blocks carry no trie updates, `eth_getProof` is refused -- so nothing reverts or rebuilds
/// them: an unwind skips the trie reverts, and a block read back from the database for a reorg
/// carries no trie updates, as an in-memory block on the same chain does. Without this, both
/// recomputed a Merkle-Patricia root over the whole hashed state against empty trie tables
/// (15 s on chain 94's 6.7M accounts, mxcp1-s) and the unwind wrote that trie into the tables.
pub fn qmdb_owns_state() -> bool {
    registered().is_some()
}

static TRIE_REVERT_COMPUTES: AtomicU64 = AtomicU64::new(0);

/// Counts one trie-revert computation from the database (the changeset cache's fallback,
/// `compute_range_trie_changesets`): a probe for tests, no behaviour hangs on it.
pub fn note_trie_revert_compute() {
    TRIE_REVERT_COMPUTES.fetch_add(1, Ordering::Relaxed);
}

/// How many trie-revert computations from the database this process has run
/// ([`note_trie_revert_compute`]).
pub fn trie_revert_computes() -> u64 {
    TRIE_REVERT_COMPUTES.load(Ordering::Relaxed)
}

/// The registered reader and the mode, when reads should consult it.
#[inline]
pub fn reader() -> Option<(&'static dyn N42StateReader, ReadsMode)> {
    let reader = READER.get()?;
    match mode() {
        ReadsMode::Off => None,
        mode => Some((reader.as_ref(), mode)),
    }
}

static CHECKS: AtomicU64 = AtomicU64::new(0);
static MISMATCHES: AtomicU64 = AtomicU64::new(0);
static DECLINES: AtomicU64 = AtomicU64::new(0);
/// Answers, counted per thread slot: every answered read counts one, and a
/// read runs at up to sixteen threads a block, so one shared counter was a
/// cache line every read wrote (4% of a read at sixteen threads). A thread
/// counts in its own slot; the total is their sum.
static ANSWERS: [AnswerSlot; ANSWER_SLOTS] = [const { AnswerSlot(AtomicU64::new(0)) }; ANSWER_SLOTS];
const ANSWER_SLOTS: usize = 64;
/// The largest power of two of answers already said.
static ANSWERS_SAID: AtomicU64 = AtomicU64::new(0);

/// One answer counter, on its own cache lines.
#[repr(align(128))]
struct AnswerSlot(AtomicU64);

/// The calling thread's answer slot.
fn answer_slot() -> &'static AtomicU64 {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    std::thread_local! {
        static SLOT: usize = NEXT.fetch_add(1, Ordering::Relaxed) % ANSWER_SLOTS;
    }
    let slot = SLOT.try_with(|slot| *slot).unwrap_or(0);
    &ANSWERS[slot % ANSWER_SLOTS].0
}

/// Every answer since startup: the slots' sum.
fn total_answers() -> u64 {
    ANSWERS.iter().map(|slot| slot.0.load(Ordering::Relaxed)).sum()
}

/// The answers counted in the calling thread's slot: a caller comparing it
/// before and after its own read sees whether the reader answered that read
/// (another thread moves it only when it shares the slot, 64 slots round robin).
pub fn thread_answers() -> u64 {
    answer_slot().load(Ordering::Relaxed)
}

/// The first mismatches' descriptions, for a caller that cannot see the log.
static RECENT: std::sync::Mutex<alloc::vec::Vec<alloc::string::String>> = std::sync::Mutex::new(alloc::vec::Vec::new());
const RECENT_CAP: usize = 32;

/// The descriptions of the first mismatches since startup (at most 32).
pub fn recent_mismatches() -> alloc::vec::Vec<alloc::string::String> {
    RECENT.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone()
}

/// Counters since startup: `(checks, mismatches, declines, answers)` -- verify-mode comparisons,
/// the ones that disagreed, reads the reader declined, and reads it answered in `on` mode.
pub fn stats() -> (u64, u64, u64, u64) {
    (
        CHECKS.load(Ordering::Relaxed),
        MISMATCHES.load(Ordering::Relaxed),
        DECLINES.load(Ordering::Relaxed),
        total_answers(),
    )
}

/// Counts a read the reader declined. Said at the first and at every power of two: with the
/// hashed tables no longer written a decline would read stale state, so `on` legs must show
/// how many there were (loop163 O14 logged none either way).
///
/// `version` is the block the read was asked at. The line also says where the reader stood and
/// how far the account-history index reached ([`note_history_index`]).
#[inline]
pub fn record_decline(version: BlockNumber) {
    let declines = DECLINES.fetch_add(1, Ordering::Relaxed) + 1;
    if declines.is_power_of_two() {
        let answers = total_answers();
        let stands = registered().map(|reader| reader.describe(version)).unwrap_or_default();
        let indexed_through = HISTORY_INDEX.load(Ordering::Relaxed);
        tracing::warn!(
            target: "n42::qmdb_reads",
            declines, answers, version, stands, indexed_through, tables_off = hashed_tables_off(),
            "QMDB reader declined a read; without the hashed tables it is an error"
        );
    }
}

/// The last block the account-history index reached, as the last batch recorded it (`0`: not told).
static HISTORY_INDEX: AtomicU64 = AtomicU64::new(0);

/// Notes how far the account-history index reaches, for [`record_decline`]'s line.
pub fn note_history_index(indexed_through: BlockNumber) {
    HISTORY_INDEX.store(indexed_through, Ordering::Relaxed);
}

/// Counts a read the reader answered. Said once the total passes each power of
/// two from 65,536 (the total is summed every 4,096 answers of a slot, so the
/// line comes that many answers late at most).
#[inline]
pub fn record_answer() {
    let counted = answer_slot().fetch_add(1, Ordering::Relaxed) + 1;
    if counted.is_multiple_of(4096) {
        let answers = total_answers();
        if answers >= 1 << 16 {
            let power = 1u64 << (63 - answers.leading_zeros());
            if ANSWERS_SAID.fetch_max(power, Ordering::Relaxed) < power {
                let declines = DECLINES.load(Ordering::Relaxed);
                tracing::info!(target: "n42::qmdb_reads", answers, declines, "QMDB reads served");
            }
        }
    }
}

fn record_check(matched: bool, describe: impl FnOnce() -> String) {
    let checks = CHECKS.fetch_add(1, Ordering::Relaxed) + 1;
    if !matched {
        let mismatches = MISMATCHES.fetch_add(1, Ordering::Relaxed) + 1;
        if mismatches <= RECENT_CAP as u64 || mismatches.is_power_of_two() {
            let detail = describe();
            tracing::warn!(target: "n42::qmdb_reads", mismatches, checks, %detail, "QMDB read disagrees with the database");
            let mut recent = RECENT.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            if recent.len() < RECENT_CAP {
                recent.push(detail);
            }
        }
    }
    if checks.is_power_of_two() && checks >= 1 << 16 {
        let (_, mismatches, declines, _) = stats();
        tracing::info!(target: "n42::qmdb_reads", checks, mismatches, declines, "QMDB read verification");
    }
}

/// Compares an account the reader answered with the database's. An account's code hash is
/// compared as the EVM sees it (no hash is the empty-code hash).
pub fn verify_account(address: &Address, version: BlockNumber, reader: &Option<Account>, database: &Option<Account>) {
    let same = match (reader, database) {
        (Some(a), Some(b)) => {
            a.nonce == b.nonce && a.balance == b.balance && a.get_bytecode_hash() == b.get_bytecode_hash()
        }
        (None, None) => true,
        _ => false,
    };
    record_check(same, || format!("account {address} at {version}: qmdb {reader:?}, database {database:?}"));
}

/// Compares a storage slot the reader answered with the database's (absent and zero are the same).
pub fn verify_storage(address: &Address, slot: &B256, version: BlockNumber, reader: Option<U256>, database: Option<U256>) {
    let same = reader.unwrap_or_default() == database.unwrap_or_default();
    record_check(same, || format!("slot {slot} of {address} at {version}: qmdb {reader:?}, database {database:?}"));
}
