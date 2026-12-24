// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Consensus state that has to survive a restart.
//!
//! Two things are stored, for two different reasons.
//!
//! **The vote log is a safety requirement, and so is the lock in it.**
//! HotStuff-2 forbids voting twice in one view. In memory that is
//! `RoundState::last_voted_view`; across a crash it is this file. A node that
//! restarts without it re-votes in views it had already signed, which is
//! equivocation -- indistinguishable, to everyone else, from a validator
//! deliberately signing two conflicting values. So the log is written *before*
//! the signature, and [`n42_h2_consensus::VoteLogWriter`]'s contract is that an
//! fsync failure aborts the vote rather than proceeding unlogged.
//!
//! The locked QC is recorded in the same fsync. A vote is also a promise not to
//! support anything the current lock forbids; the lock normally reaches the
//! checkpoint only at commit, so a node that raised its lock, commit-voted and
//! crashed would restart with an older one and R1-vote for a proposal justified
//! below the lock. One such amnesiac plus f Byzantine validators is enough to
//! form a conflicting certificate.
//!
//! **The checkpoint is a liveness convenience.** It carries the view, the locked
//! and committed QCs, and the timeout count, so a restarted node rejoins near
//! the head instead of proposing from genesis -- which a live node answers with
//! `-38006 Too deep reorg` from its execution layer. Losing it costs a resync,
//! not safety.
//!
//! Recovery takes the *more conservative* of the two: the larger watermarks and
//! the higher lock. The vote log is written ahead of the checkpoint, so it can
//! legitimately be further along, and taking the checkpoint's older values would
//! re-open exactly the window the log exists to close. A vote log with no
//! checkpoint at all still binds the node.
//!
//! **AM43: a missing journal is not a damaged one.** A node that starts with no
//! journal at all (an absent store, or one holding only the empty vote log
//! this client creates on open) does not know which views its key signed, so
//! it votes only above a vote floor. The floor comes from the operator
//! (`--consensus.vote-floor`, 0 only for a key that never signed anything on
//! this genesis, Timeouts included); without one the node abstains (it
//! signs nothing), on profile 1 until the view reports of 2f+1 other members
//! give a floor and a commit above it is durable
//! (see `n42_h2_consensus::protocol::vote_floor`).
//! The floor lives in its own small file, `vote-floor.bin`, written before the
//! engine can sign anything: "no floor" when the node starts journal-less
//! without one (so a restart, whose vote log may by then hold the views it
//! entered, still knows it has no floor), then the floor itself. The abstention is also
//! kept in `vote-abstain.bin` (rule 5e (v)): a floor file that is missing, or
//! an older copy put back, does not end it. The floor that ends it is kept
//! there as well, so a lost or older floor file does not lower it. An
//! operator's floor goes into both files at the start. One collected from view
//! reports goes into `vote-floor.bin` alone, in a state of its own ("collected,
//! F"): a restart abstains, also when `vote-abstain.bin` is lost or an older
//! copy, and a build that does not know the state refuses the file. Only after a checkpoint with a
//! durable commit and a lock above it is it settled in both files
//! (`ConsensusEngine::settle_collected_floor`).
//! Which floor a start takes, and when a vote record counts as lost, is the
//! table in [`crate::start_rules`]: everything is read first, and a start that
//! is refused writes nothing.
//!
//! * a new vote log is created holding the empty record, so 0 bytes beside
//!   any other file is a log that was cut, not one that was never used;
//! * vote log lost, another file there: no operator floor is taken, the
//!   member abstains (`Lost`);
//! * vote log holding a record, no checkpoint: accepted. The log is written
//!   ahead of the checkpoint (which comes only with a commit) and holds both
//!   watermarks and the lock, everything safety reads from the journal;
//! * a log that fails its checksum, an unreadable checkpoint or floor file:
//!   refused (`Corrupt*`).
//!
//! **Amendment O: the vote floor request.** The floor reaches `vote-floor.bin`
//! only at [`ConsensusStore::floor_start`], after the vote log was opened (and,
//! on an empty directory, created). A start with `--consensus.vote-floor F`
//! killed in between used to leave no trace of `F`: the next start without the
//! flag, or with a lower one, ran under the older floor (or abstained, or took
//! one from view reports). So the start records the request first, in
//! `vote-floor-request` beside the vote log (one line,
//! `N42-VOTE-FLOOR-REQUEST <view>`, written to a temporary file, synced,
//! renamed, the directory synced), before the vote log is opened, and only when
//! `F` is above the journal's floor ([`ConsensusStore::begin_vote_floor_request`]).
//!
//! * a request present, the journal's floor below it, and the start giving no
//!   floor or a lower one: refused (`VoteFloorRequestRefused`). A "no floor"
//!   journal (the abstaining sentinel) counts as no floor;
//! * the same floor or a higher one: accepted; once `floor_start` has made the
//!   floor durable the request is removed and the directory synced. A request
//!   left by a kill between the two is dropped by the next start that gives a
//!   floor at least as high;
//! * a request the journal already holds (a floor at least as high): dropped;
//! * a damaged request file: every start is refused (`CorruptVoteFloorRequest`).
//!
//! A mistyped, too high floor is not a trap: nothing was signed under a floor
//! the journal lacks, so the refusal names the file to move aside, and the next
//! start must still give the right floor. A kill before the request is written
//! still leaves no trace: plain-restart only after the start's own
//! `vote floor   :` line.
//!
//! A vote log that fails its checksum stops the node. The alternative is
//! guessing at which views were already signed and which lock was held, and a
//! wrong guess here is the one fault this file exists to prevent.

use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use n42_h2_consensus::dir_lock::DirLock;
use n42_h2_consensus::{committed_head_marker, first_commit_file, ConsensusError, ConsensusResult, VoteLogWriter};
use n42_h2_primitives::bls::BlsPublicKey;
use n42_h2_primitives::consensus::{EntryCertificate, QcDomain, QuorumCertificate};
use serde::{Deserialize, Serialize};
use tracing::{debug, warn};

use crate::start_rules::{decide, ElHead, LogState, StartEvidence};

/// The pre-lock record: `[vote u64 LE][commit u64 LE][crc32 u32 LE]`. Still
/// read, so a log written by an older build does not stop the node.
const LEGACY_RECORD_LEN: usize = 8 + 8 + 4;

/// Current record: `[last_vote_view u64 LE][last_commit_vote_view u64 LE]
/// [qc_len u32 LE][qc bytes][crc32 u32 LE over everything before it]`.
///
/// Rewritten in place from offset 0 and expected to fit one sector, so a torn
/// write is not expected; the checksum is there to catch it if the storage
/// disagrees. Bytes past the record are ignored.
const SECTOR_BYTES: usize = 4096;

/// AM38 item 9: the current-view extension written right after the record's
/// checksum: `[magic 8][current view u64 LE][crc32 u32 LE over the record and
/// the 16 bytes before it]`. A build that predates it reads the record and
/// ignores the extension (bytes past the record are ignored); this build reads
/// a log without it as view 0. Stale bytes left by a longer earlier record
/// cannot pass the checksum, which covers the record in front of them.
const VIEW_EXT_MAGIC: &[u8; 8] = b"N42VIEW1";
const VIEW_EXT_LEN: usize = 8 + 8 + 4;

/// AM33 restart backoff: the timeout-counter extension written right after
/// the current-view extension, when the view entered carries a non-zero
/// counter: `[magic 8][consecutive timeouts u32 LE][crc32 u32 LE over
/// everything before it]`. It records the counter the entered view's timer
/// arms with, at the same durability point as the view (gov5 journals its
/// `ConsecutiveTimeouts` the same way). A reader that predates it ignores it
/// (bytes past the record are ignored); this build reads a log without it,
/// or one whose view extension is missing, as 0. A counter of 0 writes no
/// extension, so such a record is byte for byte the older one; stale bytes
/// left by an earlier record cannot pass the checksum, because the view,
/// the watermarks and the lock in front of them only ever rise.
const TIMEOUTS_EXT_MAGIC: &[u8; 8] = b"N42TOUT1";
const TIMEOUTS_EXT_LEN: usize = 8 + 4 + 4;

/// v1.4 V14-1: the entry-certificate slots, A and B, each in a region of
/// its own at a fixed offset of the vote-log file, beyond the record's
/// sector: slot `i` at `ENTRY_SLOT_BASE + i * ENTRY_SLOT_SIZE`. A slot is
/// `[magic 8][index u8][seq u64 LE][len u32 LE][bincode certificate, len
/// bytes][crc32 u32 LE over everything before it]`.
///
/// The vote record keeps the v1.3 bytes and position exactly (offset 0,
/// one sector, rewritten in place as before), so its torn-write exposure is
/// v1.3's. A new certificate is written alone into the slot holding the
/// older one (the A/B flip) at that slot's fixed offset; the other slot's
/// bytes are not touched, so one torn write damages at most the slot being
/// written. The record and the slot reach the disk under one `sync_data`
/// before anything signed in the view is sent; any subset of the two being
/// durable is safe (a slot alone only adds a certificate this node held; a
/// record alone is v1.3's state).
///
/// The read is fail-closed per slot: a torn or invalid slot is skipped, the
/// other one still counts, and with neither the node reads as having no
/// entry record (E falls to 1 and it answers no view request until its next
/// journalled entry; it never refuses to start). Slots do not depend on the
/// record: every valid slot holds a certificate this node really held, so
/// a stale one can only make E lower. Certificates from disk are checked by
/// their CRC only, for the same reason. A v1.3 binary reads the record and
/// ignores everything past it (identical on `cc2b119c3`), and its in-place
/// rewrites never reach the slots.
const ENTRY_SLOT_MAGIC: &[u8; 8] = b"N42ENTS1";
/// Where slot A starts: the record's sector ends here.
const ENTRY_SLOT_BASE: usize = SECTOR_BYTES;
/// Each slot's region (16 sectors): a JC at 4,096 validators is 16,490
/// bytes on the wire and about as much in bincode.
const ENTRY_SLOT_SIZE: usize = 64 * 1024;
/// magic, index, seq, len.
const ENTRY_SLOT_HEAD: usize = 8 + 1 + 8 + 4;
/// v1.4 V14-1 (Q4): the tag before a slot certificate's QC signing domain,
/// after the bincode certificate and inside the slot's length.
const ENTRY_DOMAIN_MAGIC: &[u8; 8] = b"N42QDOM1";
/// The largest certificate a slot holds.
const ENTRY_SLOT_MAX: usize = ENTRY_SLOT_SIZE - ENTRY_SLOT_HEAD - 4;

const VOTE_LOG_FILE: &str = "vote-log.bin";
const CHECKPOINT_FILE: &str = "consensus-checkpoint.json";

/// AM48 1.5b SAVE guard hits ([`ConsensusStore::save`]).
static LOCK_ABOVE_VIEW_REFUSALS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// How many checkpoints the AM48 SAVE guard refused in this process (a
/// lock above the checkpoint's view). Non-zero is a bug.
pub fn checkpoint_lock_above_view_refusals() -> u64 {
    LOCK_ABOVE_VIEW_REFUSALS.load(std::sync::atomic::Ordering::Relaxed)
}
/// AM43: the vote floor of a node that started without its journal.
const VOTE_FLOOR_FILE: &str = "vote-floor.bin";
/// Rule 5e (v): the abstention again, in the format of the vote-floor file.
/// It says "no floor" or "lost" while a restart has to abstain. Then it holds
/// the floor a second time and stays; a member that never abstained gets it so
/// at its first start with a floor.
const VOTE_ABSTAIN_FILE: &str = "vote-abstain.bin";
/// `[magic 8][state u8][floor u64 LE][crc32 u32 LE over the 17 bytes before]`.
/// States: 0 no floor, 1 settled, 2 lost, 3 collected, 4 collected after a loss
/// (3 and 4 in the vote-floor file only). A build that does not know a state
/// refuses to start on it.
const VOTE_FLOOR_MAGIC: &[u8; 8] = b"N42VFLR1";
const VOTE_FLOOR_LEN: usize = 8 + 1 + 8 + 4;
/// Amendment O: a floor an operator asked for that the journal may not hold
/// yet (`N42-VOTE-FLOOR-REQUEST <view>\n`).
const VOTE_FLOOR_REQUEST_FILE: &str = "vote-floor-request";
const VOTE_FLOOR_REQUEST_TAG: &str = "N42-VOTE-FLOOR-REQUEST";

/// What a restarted node needs to rejoin near the head.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsensusCheckpoint {
    /// The view the node was in.
    pub view: u64,
    /// The QC it was locked on.
    pub locked_qc: QuorumCertificate,
    /// The QC of the last block it committed.
    pub last_committed_qc: QuorumCertificate,
    /// Consecutive timeouts, which set the pacemaker's backoff.
    pub consecutive_timeouts: u32,
    /// The highest view it cast an R1 vote in.
    pub last_voted_view: u64,
    /// The highest view it cast an R2 commit vote in.
    pub last_commit_voted_view: u64,
}

/// Why consensus state could not be read or written.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// The store's directory or files could not be used.
    #[error("consensus store at {path}: {source}")]
    Io {
        /// What was being opened or written.
        path: PathBuf,
        /// The underlying error.
        source: std::io::Error,
    },
    /// Another store holds the directory: a validator runs on it.
    #[error("consensus directory {dir} is in use ({holder}); refusing to start a second validator on it, nothing was written")]
    InUse {
        /// The store's directory.
        dir: PathBuf,
        /// What its lock file says of the last holder.
        holder: String,
    },
    /// The vote log is corrupt. The node must not start: continuing means
    /// guessing which views were already signed, and a wrong guess is
    /// equivocation.
    #[error("vote log at {path} failed its checksum; refusing to guess which views were signed")]
    CorruptVoteLog {
        /// The file that failed.
        path: PathBuf,
    },
    /// AM43 rule 5: the journal is only partly there. Not treated as missing:
    /// the part that is gone may have held the votes that bind this key.
    #[error("consensus journal at {dir} is incomplete ({reason}); refusing to start rather than treat it as missing")]
    PartialJournal {
        /// The store's directory.
        dir: PathBuf,
        /// What is missing.
        reason: &'static str,
    },
    /// Rule 5d: the vote record is lost, so no operator floor is taken.
    #[error(
        "vote floor {floor} refused: this directory has lost its vote record ({dir}: vote log {log}), so no floor is accepted here. \
         {highest}; that is a least view, the key may have signed in later ones. Two ways out: \
         (1) start without --consensus.vote-floor: on profile 1 the member abstains until the view reports of 2f+1 other members give its floor; \
         (2) if too few answer: a new data directory with an operator floor. Take the highest view in this member's own logs and the \
         current view of every running member, add 24, round up to a tenure start. One member at a time"
    )]
    FloorAfterLoss {
        /// The operator's floor.
        floor: u64,
        /// The store's directory.
        dir: PathBuf,
        /// The state of the vote log.
        log: LogState,
        /// The highest view another file names, for the operator.
        highest: String,
    },
    /// Rules 5a, 5c and 5e: a member without a record, or one that
    /// abstained, whose disk names a view at or above the floor.
    #[error(
        "vote floor {floor} refused: {what} names view {view} at least. Give a floor above every view this key may have signed in, \
         Timeouts included; a new key beside a snapshot needs a floor above the snapshot's view as well"
    )]
    FloorTooLow {
        /// The operator's floor.
        floor: u64,
        /// The highest view named.
        view: u64,
        /// By what.
        what: &'static str,
    },
    /// The member's own record is whole and names a view above the
    /// operator's floor, so the floor is a wrong or a leftover one.
    #[error(
        "vote floor {floor} refused: this member's vote record is whole and {what} names view {view}. The record binds by itself: \
         start without --consensus.vote-floor (one left in a script or a unit file has to go), or give a floor of {view} or higher"
    )]
    FloorBelowRecord {
        /// The operator's floor.
        floor: u64,
        /// The highest view the record names.
        view: u64,
        /// By what.
        what: &'static str,
    },
    /// The operator's floor cannot be compared with what is here.
    #[error("vote floor {floor} refused: there is no whole vote record here, and {reason}, so the floor cannot be checked")]
    FloorNotChecked {
        /// The operator's floor.
        floor: u64,
        /// What could not be read.
        reason: String,
    },
    /// The vote-floor file failed its checksum or is not one.
    #[error("vote floor at {path} is unreadable; refusing to guess the floor")]
    CorruptVoteFloor {
        /// The file that failed.
        path: PathBuf,
    },
    /// Amendment O: an earlier start asked for a floor the journal does not
    /// hold, and this start gives no floor or a lower one.
    #[error(
        "vote floor request at {path} asks for vote floor {requested}, but this start gives {} and the journal's floor is {}: \
         an earlier start with --consensus.vote-floor {requested} stopped before the floor was journalled; refusing to start. \
         Restart with --consensus.vote-floor {requested} or higher (never below a floor given before). \
         If {requested} was a mistake, nothing was signed under it: move {path} aside and start with the right floor",
        describe_floor(.given),
        describe_floor(.journal)
    )]
    VoteFloorRequestRefused {
        /// The request file.
        path: PathBuf,
        /// The floor it records.
        requested: u64,
        /// The floor this start gives.
        given: Option<u64>,
        /// The journal's floor (`vote-floor.bin` Set), if any.
        journal: Option<u64>,
    },
    /// Amendment O: the request file is not one. Every start is refused.
    #[error(
        "vote floor request at {path} is unreadable; refusing to start: it records a floor an earlier start asked for. \
         Move it aside only when the floor this start gives is not below any floor given before"
    )]
    CorruptVoteFloorRequest {
        /// The file that failed.
        path: PathBuf,
    },
    /// AM48 1.1 / 1.5b SAVE guard: a checkpoint whose lock is above its view
    /// is never written (see [`ConsensusStore::save`]).
    #[error("refusing to write a checkpoint with its lock at view {lock_view} above its view {view} (AM48 1.1)")]
    LockAboveView {
        /// The checkpoint's view.
        view: u64,
        /// Its lock's view.
        lock_view: u64,
    },
    /// The checkpoint could not be parsed. Unlike the vote log this is
    /// recoverable — the node resyncs — so it is reported and skipped.
    #[error("checkpoint at {path} is unreadable: {source}")]
    CorruptCheckpoint {
        /// The file that failed.
        path: PathBuf,
        /// The parse error.
        source: serde_json::Error,
    },
}

fn describe_floor(floor: &Option<u64>) -> String {
    floor.map_or_else(|| "none".to_owned(), |floor| floor.to_string())
}

fn io(path: &Path) -> impl Fn(std::io::Error) -> StoreError + '_ {
    move |source| StoreError::Io {
        path: path.to_path_buf(),
        source,
    }
}

/// Consensus state on disk.
#[derive(Debug)]
pub struct ConsensusStore {
    dir: PathBuf,
    member: Option<StoreMember>,
    /// Held by the store and by its vote log: the directory stays taken for
    /// as long as anything can sign by it or write to it.
    lock: Arc<DirLock>,
}

/// What a start needs to know about the member and its chain to judge a vote
/// log ([`ConsensusStore::for_member`]).
#[derive(Debug, Clone)]
pub struct StoreMember {
    /// The member's consensus key: it tells its own seal on a journalled block.
    pub key: BlsPublicKey,
    /// The chain's leader tenure.
    pub tenure: u64,
    /// The first TC view that rotate-on-timeout applies to.
    pub rotate_from: Option<u64>,
    /// The chain's epoch length in views, 0 for none.
    pub epoch_length: u64,
}

impl StoreMember {
    /// The view a TC of `view` enters by itself, as the engine has it
    /// (`ConsensusEngine::view_after_tc`).
    fn view_after_tc(&self, view: u64) -> u64 {
        if !self.rotate_from.is_some_and(|from| view >= from) {
            return view.saturating_add(1);
        }
        match n42_h2_consensus::LeaderSelector::view_after_timeout(view, self.tenure, self.epoch_length, true) {
            0 => u64::MAX,
            next => next,
        }
    }
}

/// The AM43 vote-floor file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VoteFloorRecord {
    /// No file: this store never started without its journal.
    Absent,
    /// Started without a journal and without a floor: it abstained, and
    /// signed nothing under this record.
    NoFloor,
    /// No vote of either phase at or below this view.
    Set(u64),
    /// Abstaining after the vote record was lost (rule 5d); the floor that was
    /// in force before, 0 when there was none.
    Lost(u64),
    /// In `vote-floor.bin` alone: a floor collected from view reports, with no
    /// durable commit above it yet. A restart abstains, whatever the mark says.
    /// [`ConsensusStore::vote_floor`] gives it as [`Self::NoFloor`] or
    /// [`Self::Lost`]. A build that does not know the state refuses the file.
    Collected {
        /// The collected floor, the least one of the next collection.
        floor: u64,
        /// The member abstained because its vote record was lost.
        lost: bool,
    },
}

impl VoteFloorRecord {
    /// The floor it names.
    const fn floor(self) -> Option<u64> {
        match self {
            Self::Set(floor) | Self::Lost(floor) | Self::Collected { floor, .. } => Some(floor),
            Self::Absent | Self::NoFloor => None,
        }
    }

    /// Whether it records a loss.
    pub(crate) const fn is_loss(&self) -> bool {
        matches!(self, Self::Lost(_) | Self::Collected { lost: true, .. })
    }
}

/// What the engine does about the AM43 vote floor at start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FloorStart {
    /// The journal is present and no floor applies beyond its watermarks.
    None,
    /// No journal and no known floor: abstain, sign nothing
    /// (`ConsensusEngine::abstain_without_floor`).
    Abstain,
    /// The vote record is lost: abstain, and take no operator floor. The
    /// floor that was in force before; a collected one is never below it.
    AbstainAfterLoss(u64),
    /// A known floor: persisted earlier, or the operator's, never lowered
    /// (`ConsensusEngine::set_vote_floor`).
    Floor(u64),
}

impl FloorStart {
    /// The floor the engine starts with. `operator` counts here only for a
    /// member that keeps no store (no datadir): nothing was checked then, and
    /// the operator's floor is all it has. With a store it is in `self`.
    pub const fn floor_in_force(self, operator: Option<u64>, stored: bool) -> Option<u64> {
        match self {
            Self::Floor(floor) => Some(floor),
            Self::None if !stored => operator,
            _ => None,
        }
    }

    /// Whether the member abstains.
    pub const fn abstains(&self) -> bool {
        matches!(self, Self::Abstain | Self::AbstainAfterLoss(_))
    }
}

/// A start that was not refused, before anything is written
/// ([`ConsensusStore::check_start`]).
#[derive(Debug, Clone)]
pub struct StartPlan {
    /// What the engine does about the vote floor.
    pub floor: FloorStart,
    /// What the directory showed.
    pub evidence: StartEvidence,
    /// The execution layer's head.
    pub el: ElHead,
    operator: Option<u64>,
}

impl StartPlan {
    /// The least floor a collected one is raised to.
    pub fn least_floor(&self) -> u64 {
        self.evidence.least_floor(self.el)
    }
}

impl ConsensusStore {
    /// Opens (creating if needed) a store in `dir`, and takes the directory
    /// for this store and its vote log ([`DirLock`]) before it reads or writes
    /// anything else in it.
    pub fn open(dir: impl Into<PathBuf>) -> Result<Self, StoreError> {
        let dir = dir.into();
        std::fs::create_dir_all(&dir).map_err(io(&dir))?;
        let lock = DirLock::take(&dir).map_err(|error| match error.kind() {
            std::io::ErrorKind::WouldBlock => StoreError::InUse { dir: dir.clone(), holder: error.to_string() },
            _ => io(&dir)(error),
        })?;
        Ok(Self { dir, member: None, lock: Arc::new(lock) })
    }

    /// Tells the store whose directory it is. Without it a start does not look
    /// for the member's own seal on a journalled block, and takes a TC to enter
    /// the view after its own.
    #[must_use]
    pub const fn for_member(mut self, member: StoreMember) -> Self {
        self.member = Some(member);
        self
    }

    /// The AM43 floor record: an abstention that the vote-floor file or
    /// `vote-abstain.bin` shows holds, whatever the other one says; of two
    /// floors the higher one.
    pub fn vote_floor(&self) -> Result<VoteFloorRecord, StoreError> {
        Ok(self.floor_record()?.0)
    }

    /// [`Self::vote_floor`], and a floor that was in force once.
    fn floor_record(&self) -> Result<(VoteFloorRecord, Option<u64>), StoreError> {
        use VoteFloorRecord::{Collected, Lost, NoFloor, Set};
        let (file, mark) =
            (read_vote_floor(&self.dir.join(VOTE_FLOOR_FILE))?, read_vote_floor(&self.dir.join(VOTE_ABSTAIN_FILE))?);
        let held = file.floor().max(mark.floor());
        let record = match (file, mark) {
            (file, mark) if file.is_loss() || mark.is_loss() => Lost(held.unwrap_or(0)),
            // An abstention, its floor collected or not, also when the mark is
            // gone or an older copy: the file is settled before the mark, so no
            // crash leaves "no floor" beside a settled mark. The mark's floor
            // counts all the same.
            (NoFloor | Collected { .. }, _) | (_, NoFloor | Collected { .. }) => NoFloor,
            // The mark got its floor after the file did: a file that is gone, or
            // has a lower one, is an older copy.
            (_, Set(_)) => Set(held.unwrap_or(0)),
            (file, _) => file,
        };
        Ok((record, held))
    }

    /// Reads what this directory shows, writing nothing.
    pub fn start_evidence(&self) -> Result<StartEvidence, StoreError> {
        let logged = self.read_log()?;
        let log = match std::fs::metadata(self.dir.join(VOTE_LOG_FILE)) {
            Err(_) => LogState::Missing,
            Ok(meta) if meta.len() == 0 => LogState::Cut,
            Ok(_) if logged == VoteRecord::EMPTY => LogState::Empty,
            Ok(_) => LogState::Records,
        };
        let (record, floor) = self.floor_record()?;
        let mut views = vec![(
            "the vote log",
            [
                logged.last_vote_view,
                logged.last_commit_vote_view,
                logged.current_view,
                logged.lock_view().unwrap_or(0),
                logged.entry_certificates().iter().map(|cert| self.enters(cert)).max().unwrap_or(0),
            ]
            .into_iter()
            .fold(0, u64::max),
        )];
        let mut traces = Vec::new();
        let checkpoint = self.read_checkpoint()?;
        if let Some(held) = &checkpoint {
            traces.push("the checkpoint");
            views.push((
                "the checkpoint",
                [
                    held.view,
                    held.last_voted_view,
                    held.last_commit_voted_view,
                    held.locked_qc.view,
                    held.last_committed_qc.view,
                ]
                .into_iter()
                .fold(0, u64::max),
            ));
        }
        let marker_path = committed_head_marker::marker_path(&self.dir);
        let marker = committed_head_marker::read(&marker_path);
        // A bundle's init writes the marker from its anchor before this
        // member ever runs: that one shows no earlier life.
        let own = match &marker {
            Ok(None) => false,
            Ok(Some(marker)) => crate::cp1_anchor::anchor_block(&self.dir) != Some(marker.hash),
            Err(_) => true,
        };
        if own {
            traces.push("the committed-head marker");
        }
        // Only a member that ran writes this one, and a damaged one was one.
        if !matches!(first_commit_file::read(&first_commit_file::first_commit_path(&marker_path)), Ok(None)) {
            traces.push("the record of the first commit");
        }
        let blocks = crate::block_journal::header_views(&self.dir.join(crate::block_journal::JOURNAL_DIR));
        let mut unreadable = None;
        if blocks.blocks > 0 {
            traces.push("the block journal");
            views.push(("the block journal", blocks.highest));
        }
        let stale = if log == LogState::Records {
            self.older_log(&logged, floor.unwrap_or(0), checkpoint.as_ref(), &blocks.headers)
        } else {
            None
        };
        if let Some(file) = blocks.unreadable {
            unreadable = Some(format!("the block journal ({file})"));
        }
        Ok(StartEvidence {
            dir: self.dir.clone(),
            log,
            record,
            floor,
            traces,
            views,
            unreadable,
            stale,
            committed_height: marker.ok().flatten().and_then(|marker| marker.height),
        })
    }

    /// The view `cert` lets its holder enter.
    fn enters(&self, cert: &EntryCertificate) -> u64 {
        cert.enter(|view| self.member.as_ref().map_or_else(|| view.saturating_add(1), |member| member.view_after_tc(view)))
    }

    /// Whether the vote log is older than the files beside it (an old copy put
    /// back), and by what that shows. Every one of these is written to the log
    /// first:
    ///
    /// * (a) a vote or commit vote, before the checkpoint that names it;
    /// * (b) the self-vote in a view, before this key seals a block of it;
    /// * (c) a view entered, before a checkpoint is written in it and before
    ///   any block of it is journalled: a journalled block is certified in a
    ///   view this member has entered, and its header's view is not above that.
    ///
    /// (c) leaves out view 1, which is entered without a write, and a log that
    /// holds no readable view (written before AM38 item 9, or cut off in the
    /// rewrite of a later record). The checkpoint's lock and last committed QC
    /// do not count for it: after a failed entry write they may be above the
    /// view. A floor `floor` in force stands for all views up to it: a log
    /// that was made anew after a loss holds none of them.
    fn older_log(
        &self,
        logged: &VoteRecord,
        floor: u64,
        checkpoint: Option<&ConsensusCheckpoint>,
        headers: &[(u64, n42_h2_consensus::N42Header)],
    ) -> Option<String> {
        let (vote, commit) = (logged.last_vote_view.max(floor), logged.last_commit_vote_view.max(floor));
        if let Some(held) = checkpoint {
            for (what, there, here) in
                [("vote", held.last_voted_view, vote), ("commit vote", held.last_commit_voted_view, commit)]
            {
                if there > here {
                    return Some(format!("the checkpoint names a {what} in view {there}, the vote log none above view {here}"));
                }
            }
        }
        if let Some(member) = &self.member
            && let Some((view, _)) = headers
                .iter()
                .find(|(view, header)| *view > vote && n42_h2_consensus::verify_seal(header, &member.key).is_ok())
        {
            return Some(format!("a journalled block of view {view} has this key's seal, the vote log names no vote above view {vote}"));
        }
        if logged.current_view == 0 {
            return None;
        }
        let here = logged.entry_certificates().iter().map(|cert| self.enters(cert)).fold(vote.max(commit).max(logged.current_view), u64::max);
        let journalled = headers.iter().map(|(view, _)| *view).max().unwrap_or(0);
        [("the checkpoint", checkpoint.map_or(0, |held| held.view)), ("the block journal", journalled)]
            .into_iter()
            .find(|(_, there)| *there >= 2 && *there > here)
            .map(|(what, there)| format!("{what} names view {there}, the vote log none above view {here}"))
    }

    /// The checks of a validator's start, before anything is written:
    /// `operator` is the operator's floor (`--consensus.vote-floor`, "this key
    /// signed nothing above this view"), `el` the execution layer's head. A
    /// refusal leaves the directory as it was.
    pub fn check_start(&self, operator: Option<u64>, el: ElHead) -> Result<StartPlan, StoreError> {
        let evidence = self.start_evidence()?;
        let floor = decide(&evidence, operator, el)?;
        // Amendment O. A lost record takes no floor, so there a request left
        // by an earlier start does not stand in the way of abstaining.
        if !matches!(floor, FloorStart::AbstainAfterLoss(_)) {
            self.check_vote_floor_request(operator)?;
        }
        Ok(StartPlan { floor, evidence, el, operator })
    }

    /// An observer's start: it signs nothing, so nothing is refused, and no
    /// operator floor or request is looked at. A loss, an older vote log
    /// included, is recorded all the same: the directory may go back to the
    /// member, and the views an observer writes to the log would hide it.
    pub fn observer_start(&self) -> Result<StartPlan, StoreError> {
        let (evidence, el) = (self.start_evidence()?, ElHead::GENESIS);
        Ok(StartPlan { floor: decide(&evidence, None, el)?, evidence, el, operator: None })
    }

    /// Writes what `plan` decided, before the engine can sign: the request,
    /// the vote log, the floor or its absence. The order leaves nothing after
    /// a crash that reads as less than it was: a loss is recorded before a
    /// vote log exists again, and an abstention ends in the floor file first.
    pub fn begin_start(&self, plan: &StartPlan) -> Result<(), StoreError> {
        let (floor, abstain) = (self.dir.join(VOTE_FLOOR_FILE), self.dir.join(VOTE_ABSTAIN_FILE));
        match plan.floor {
            FloorStart::None => {}
            FloorStart::Floor(at) => {
                // Checked above; an observer has none to record.
                if plan.operator.is_some() {
                    self.begin_vote_floor_request(plan.operator)?;
                }
                create_vote_log(&self.dir.join(VOTE_LOG_FILE))?;
                settle_vote_floor(&self.dir, at)?;
                // Amendment O: the floor is durable now; a request it covers goes.
                self.finish_vote_floor_request()?;
            }
            FloorStart::Abstain => {
                create_vote_log(&self.dir.join(VOTE_LOG_FILE))?;
                // A floor in the mark alone goes to the floor file first, in a
                // state that leaves the member abstaining.
                if let VoteFloorRecord::Set(held) = read_vote_floor(&abstain)? {
                    record_collected(&self.dir, held)?;
                }
                write_vote_floor(&abstain, VoteFloorRecord::NoFloor)?;
                // An older floor under the abstention stays readable.
                if read_vote_floor(&floor)? == VoteFloorRecord::Absent {
                    write_vote_floor(&floor, VoteFloorRecord::NoFloor)?;
                }
            }
            FloorStart::AbstainAfterLoss(held) => {
                write_vote_floor(&abstain, VoteFloorRecord::Lost(held))?;
                write_vote_floor(&floor, VoteFloorRecord::Lost(held))?;
                create_vote_log(&self.dir.join(VOTE_LOG_FILE))?;
                remove_durably(&self.vote_floor_request_path())?;
            }
        }
        Ok(())
    }

    /// [`Self::check_start`] and [`Self::begin_start`] in one.
    pub fn floor_start(&self, operator: Option<u64>, el: ElHead) -> Result<FloorStart, StoreError> {
        let plan = self.check_start(operator, el)?;
        self.begin_start(&plan)?;
        Ok(plan.floor)
    }

    /// Amendment O: the floor recorded in `vote-floor-request`, if any.
    pub fn vote_floor_request(&self) -> Result<Option<u64>, StoreError> {
        read_vote_floor_request(&self.vote_floor_request_path())
    }

    /// The request file (`vote-floor-request`), for log lines and operators.
    pub fn vote_floor_request_path(&self) -> PathBuf {
        self.dir.join(VOTE_FLOOR_REQUEST_FILE)
    }

    /// The journal's floor: `vote-floor.bin` Set. "No floor" (the abstaining
    /// sentinel) and no file are no floor.
    fn journal_floor(&self) -> Result<Option<u64>, StoreError> {
        Ok(match self.vote_floor()? {
            VoteFloorRecord::Set(floor) => Some(floor),
            _ => None,
        })
    }

    /// Amendment O: refuses a start that would leave an earlier floor request
    /// behind. Writes nothing.
    fn check_vote_floor_request(&self, operator: Option<u64>) -> Result<(), StoreError> {
        let path = self.vote_floor_request_path();
        let request = read_vote_floor_request(&path)?;
        let journal = self.journal_floor()?;
        match request {
            Some(requested)
                if journal.is_none_or(|held| held < requested) && operator.is_none_or(|given| given < requested) =>
            {
                Err(StoreError::VoteFloorRequestRefused { path, requested, given: operator, journal })
            }
            _ => Ok(()),
        }
    }

    /// Amendment O, the first step of a start, before the vote log is opened:
    /// refuses a start that would leave an earlier floor request behind, and
    /// records `operator` (`--consensus.vote-floor`) when it is above the
    /// journal's floor, durably, before anything else is written.
    ///
    /// Refused: a request present, the journal's floor below it, and
    /// `operator` none or lower. A damaged request file refuses every start.
    pub fn begin_vote_floor_request(&self, operator: Option<u64>) -> Result<(), StoreError> {
        self.check_vote_floor_request(operator)?;
        let path = self.vote_floor_request_path();
        let (request, journal) = (read_vote_floor_request(&path)?, self.journal_floor()?);
        if let Some(floor) = operator
            && journal.is_none_or(|held| floor > held)
            && request.is_none_or(|requested| floor > requested)
        {
            write_vote_floor_request(&path, floor)?;
        }
        Ok(())
    }

    /// Amendment O: removes the request once the journal holds a floor at
    /// least as high, and syncs the directory. Called by
    /// [`Self::floor_start`] after it has written the floor; a request the
    /// journal does not cover stays.
    pub fn finish_vote_floor_request(&self) -> Result<(), StoreError> {
        let path = self.vote_floor_request_path();
        let Some(requested) = read_vote_floor_request(&path)? else {
            return Ok(());
        };
        if self.journal_floor()?.is_some_and(|held| held >= requested) {
            remove_durably(&path)?;
            debug!(target: "n42.h2.store", requested, "vote floor request journalled; removed");
        }
        Ok(())
    }

    /// v1.4 V14-1: the certificates of the entry record's valid slots (none
    /// for a fresh store, a v1.3 journal or a damaged record), for
    /// `ConsensusEngine::restore_entry_certificates`. Fail-closed: a damaged
    /// slot is skipped, never an error.
    pub fn entry_certificates(&self) -> Result<Vec<EntryCertificate>, StoreError> {
        Ok(self.read_log()?.entry_certificates())
    }

    /// [`Self::entry_certificates`] with each one's journalled QC domain, for
    /// `ConsensusEngine::restore_entry_certificates_with_domains`.
    pub fn entry_certificates_with_domains(&self) -> Result<Vec<(EntryCertificate, QcDomain)>, StoreError> {
        Ok(self.read_log()?.entry_certificates_with_domains())
    }

    /// The vote log, to hand to the consensus engine.
    ///
    /// Cheap to clone; the engine keeps one and calls it on the signing path.
    /// Refused where the log is missing beside another consensus file: only
    /// [`Self::begin_start`] creates one there, once the loss is recorded.
    pub fn vote_log(&self) -> Result<FileVoteLog, StoreError> {
        let path = self.dir.join(VOTE_LOG_FILE);
        if !path.exists()
            && [CHECKPOINT_FILE, VOTE_FLOOR_FILE, VOTE_ABSTAIN_FILE].iter().any(|file| self.dir.join(file).exists())
        {
            return Err(StoreError::PartialJournal {
                dir: self.dir.clone(),
                reason: "a checkpoint or a vote floor without its vote log",
            });
        }
        let mut log = FileVoteLog::open(path)?;
        log.lock = Some(Arc::clone(&self.lock));
        Ok(log)
    }

    /// The vote log's record, read without creating the file.
    fn read_log(&self) -> Result<VoteRecord, StoreError> {
        let path = self.dir.join(VOTE_LOG_FILE);
        match std::fs::read(&path) {
            Ok(raw) => decode_record(&path, &raw),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(VoteRecord::EMPTY),
            Err(error) => Err(io(&path)(error)),
        }
    }

    /// The checkpoint file, `None` when there is none.
    fn read_checkpoint(&self) -> Result<Option<ConsensusCheckpoint>, StoreError> {
        let path = self.checkpoint_path();
        match std::fs::read(&path) {
            Ok(raw) => {
                serde_json::from_slice(&raw).map(Some).map_err(|source| StoreError::CorruptCheckpoint { path, source })
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(io(&path)(error)),
        }
    }

    /// The locks the checkpoint and the vote record hold, the lower one too,
    /// which [`Self::load`] leaves out. One may be a commit whose block still
    /// waited for its place.
    pub fn recorded_locks(&self) -> Result<Vec<QuorumCertificate>, StoreError> {
        let checkpoint = self.read_checkpoint()?.map(|checkpoint| checkpoint.locked_qc);
        Ok(checkpoint.into_iter().chain(self.read_log()?.locked_qc).filter(|lock| lock.view > 0).collect())
    }

    /// The checkpoint file (`consensus-checkpoint.json`), for log lines.
    pub fn checkpoint_path(&self) -> PathBuf {
        self.dir.join(CHECKPOINT_FILE)
    }

    /// Reads the recovery state, if this node has run here before.
    ///
    /// Returns `None` for a fresh directory (no checkpoint and an empty vote
    /// log). The view and vote counters are
    /// reconciled with the vote log, taking whichever is further along — the log
    /// is written ahead of the checkpoint, so it can legitimately be newer, and
    /// taking the older value would re-open the double-vote window.
    pub fn load(&self) -> Result<Option<ConsensusCheckpoint>, StoreError> {
        // A lost vote log is the start check's business (`check_start`); the
        // lock and the commit of a checkpoint beside it still count.
        let logged = self.read_log()?;
        // The 20-byte form carried no lock. Timeouts raised its commit number
        // only in later forms, so a number above 0 there is a commit vote,
        // and the lock it was cast under is not on record.
        if logged.locked_qc.is_none() && logged.last_commit_vote_view > 0 {
            return Err(StoreError::PartialJournal {
                dir: self.dir.clone(),
                reason: "a vote record naming a commit vote without its lock",
            });
        }
        let mut checkpoint: ConsensusCheckpoint = match self.read_checkpoint()? {
            Some(checkpoint) => checkpoint,
            None => {
                if logged == VoteRecord::EMPTY {
                    return Ok(None);
                }
                // The node signed something but never checkpointed. The log
                // still binds it: build a checkpoint from it, genesis for the
                // rest, and let the node resync.
                warn!(
                    target: "n42.h2.store",
                    logged_vote = logged.last_vote_view,
                    "vote log present without a checkpoint; recovering from the log alone",
                );
                ConsensusCheckpoint {
                    view: 0,
                    locked_qc: QuorumCertificate::genesis(),
                    last_committed_qc: QuorumCertificate::genesis(),
                    consecutive_timeouts: 0,
                    last_voted_view: 0,
                    last_commit_voted_view: 0,
                }
            }
        };

        // The checkpoint's own view, before it is reconciled with the log.
        let checkpoint_view = checkpoint.view;
        let (logged_vote, logged_commit) = (logged.last_vote_view, logged.last_commit_vote_view);
        if logged_vote > checkpoint.last_voted_view
            || logged_commit > checkpoint.last_commit_voted_view
        {
            // Normal: the crash landed between signing and checkpointing.
            debug!(
                target: "n42.h2.store",
                checkpoint_vote = checkpoint.last_voted_view,
                logged_vote,
                "vote log is ahead of the checkpoint; taking the log",
            );
        }
        checkpoint.last_voted_view = checkpoint.last_voted_view.max(logged_vote);
        checkpoint.last_commit_voted_view = checkpoint.last_commit_voted_view.max(logged_commit);
        // The lock is a safety requirement like the watermarks: a vote cast
        // under a higher lock than the checkpoint's must not be followed by a
        // proposal that lock forbids.
        if let Some(lock) = logged
            .locked_qc
            .filter(|lock| lock.view > checkpoint.locked_qc.view)
        {
            debug!(
                target: "n42.h2.store",
                checkpoint_lock = checkpoint.locked_qc.view,
                logged_lock = lock.view,
                "vote log holds a higher lock than the checkpoint; taking the log",
            );
            checkpoint.locked_qc = lock;
        }
        // A node must not resume in a view it has already voted in, nor
        // below the view it last entered (AM38 item 9).
        checkpoint.view = checkpoint
            .view
            .max(checkpoint.last_voted_view)
            .max(checkpoint.last_commit_voted_view)
            .max(logged.current_view);
        // AM33: the backoff of the view resumed, from the newer of the two
        // records. A view's entry record is written before anything is done
        // in it, so a checkpoint at or above the journalled entry view was
        // written after it and holds the newer count (a commit in that view
        // resets it); below it, the entry record's count is the one the
        // last view entered armed with. Capped, as the engine caps it, so a
        // damaged record cannot arm an absurd backoff.
        //
        // The restored count drives the next Timeout and every later view.
        // The resumed view's first timer still starts at the base timeout
        // (AM42 item 1 (a): `ConsensusEngine::announce_view`, and the
        // service's mesh wait), which is unchanged on purpose.
        let restored_timeouts = if checkpoint_view >= logged.current_view {
            checkpoint.consecutive_timeouts
        } else {
            logged.consecutive_timeouts
        };
        checkpoint.consecutive_timeouts =
            restored_timeouts.min(n42_h2_consensus::MAX_RECOVERED_CONSECUTIVE_TIMEOUTS);
        if logged.current_view > 0 {
            tracing::info!(target: "n42.h2.store", persisted_entry = logged.current_view,
                consecutive_timeouts = checkpoint.consecutive_timeouts,
                "restored view={} (persisted entry)", checkpoint.view);
        }
        Ok(Some(checkpoint))
    }

    /// Writes the recovery state.
    ///
    /// Written to a temporary file and renamed, so a crash mid-write leaves the
    /// previous checkpoint intact rather than a truncated one. Losing an update
    /// costs a resync; reading a half-written one would have the node resume on
    /// a QC that was never whole.
    ///
    /// AM48 1.5b SAVE guard: a checkpoint with `locked_qc.view > view` is
    /// refused, as AM48 FINAL requires (ERROR, [`checkpoint_lock_above_view_refusals`]
    /// counted, a debug assertion; never a release panic). Nothing is lowered:
    /// the previous checkpoint stays on disk and the in-memory state is not
    /// touched, so the next save whose lock is at or below its view writes.
    /// Step 2 keeps the lock at or below the view on every road, so a hit is
    /// a bug. A last committed QC
    /// above the view is written: a Decide above the view whose entry write
    /// failed leaves it in memory, and the restart repair (1.5b) re-verifies
    /// it and enters the view after it.
    pub fn save(&self, checkpoint: &ConsensusCheckpoint) -> Result<(), StoreError> {
        if checkpoint.locked_qc.view > checkpoint.view {
            LOCK_ABOVE_VIEW_REFUSALS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            tracing::error!(target: "n42.h2.store", view = checkpoint.view, lock_view = checkpoint.locked_qc.view,
                "AM48 1.1: refusing to write a checkpoint whose lock is above its view");
            debug_assert!(
                false,
                "AM48 1.1: a checkpoint with its lock at {} above its view {}",
                checkpoint.locked_qc.view, checkpoint.view
            );
            return Err(StoreError::LockAboveView { view: checkpoint.view, lock_view: checkpoint.locked_qc.view });
        }
        let path = self.dir.join(CHECKPOINT_FILE);
        #[cfg(test)]
        write_cut::next(&path)?;
        let temp = path.with_extension("json.tmp");
        let encoded = serde_json::to_vec_pretty(checkpoint).map_err(|source| {
            StoreError::CorruptCheckpoint {
                path: path.clone(),
                source,
            }
        })?;
        {
            let mut file = File::create(&temp).map_err(io(&temp))?;
            file.write_all(&encoded).map_err(io(&temp))?;
            file.sync_all().map_err(io(&temp))?;
        }
        std::fs::rename(&temp, &path).map_err(io(&path))?;
        // The rename itself needs to reach the disk, or a crash can leave the
        // directory entry pointing at the old file: without that sync the
        // checkpoint is not written, and nothing may be built on it.
        sync_parent(&path)
    }
}

/// One slot of the entry-certificate extension.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntrySlot {
    /// Written order: the higher slot is the newer.
    pub seq: u64,
    /// The bincode certificate.
    pub cert: Vec<u8>,
}

impl EntrySlot {
    /// The certificate, if it decodes. Bytes after it (the domain trailer,
    /// or a later field) are ignored, as a v1.4 reader must.
    pub fn certificate(&self) -> Option<EntryCertificate> {
        bincode::deserialize(&self.cert).ok()
    }

    /// The signing domain of the certificate's QC (a TC's `HighQC`) from the
    /// trailer after it; [`QcDomain::Unknown`] when there is none (a slot
    /// written before the tag, a JC) or it does not decode: the safe
    /// reading, the domain is then found by verification.
    pub fn domain(&self) -> QcDomain {
        let Some(len) = self.certificate().and_then(|cert| bincode::serialize(&cert).ok()).map(|bytes| bytes.len())
        else {
            return QcDomain::Unknown;
        };
        match self.cert.get(len..) {
            Some(rest) if rest.starts_with(ENTRY_DOMAIN_MAGIC) => {
                bincode::deserialize(&rest[ENTRY_DOMAIN_MAGIC.len()..]).unwrap_or_default()
            }
            _ => QcDomain::Unknown,
        }
    }
}

/// The bytes of a slot's certificate: the bincode certificate, then, for a
/// known domain, [`ENTRY_DOMAIN_MAGIC`] and the bincode domain. A reader
/// that predates the tag decodes the certificate and ignores the rest.
fn encode_entry_cert(cert: &EntryCertificate, domain: QcDomain) -> Result<Vec<u8>, bincode::Error> {
    let mut out = bincode::serialize(cert)?;
    if domain.is_known() {
        out.extend_from_slice(ENTRY_DOMAIN_MAGIC);
        out.extend_from_slice(&bincode::serialize(&domain)?);
    }
    Ok(out)
}

/// What the vote log holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VoteRecord {
    /// The highest R1 vote view.
    pub last_vote_view: u64,
    /// The highest R2 commit vote view.
    pub last_commit_vote_view: u64,
    /// The highest locked QC the node voted under. `None` for a log written
    /// before the lock was recorded, or a fresh one.
    pub locked_qc: Option<QuorumCertificate>,
    /// AM38 item 9: the highest view this node entered, recorded on entry.
    /// 0 for a log written before the view was recorded.
    pub current_view: u64,
    /// AM33: the consecutive-timeout count `current_view`'s timer armed
    /// with, recorded with the view. 0 for a log written before the count
    /// was recorded.
    pub consecutive_timeouts: u32,
    /// v1.4 V14-1: the two entry-certificate slots (A, B) that passed their
    /// checks; `None` for an empty, missing, torn or invalid slot.
    pub entry_slots: [Option<EntrySlot>; 2],
}

impl VoteRecord {
    const EMPTY: Self = Self {
        last_vote_view: 0,
        last_commit_vote_view: 0,
        locked_qc: None,
        current_view: 0,
        consecutive_timeouts: 0,
        entry_slots: [None, None],
    };

    /// The certificates of the valid slots that decode (0 to 2). The
    /// engine keeps the maximal one (`restore_entry_certificates`).
    pub fn entry_certificates(&self) -> Vec<EntryCertificate> {
        self.entry_slots.iter().flatten().filter_map(EntrySlot::certificate).collect()
    }

    /// [`Self::entry_certificates`] with each one's journalled QC domain
    /// ([`QcDomain::Unknown`] when the slot has none).
    pub fn entry_certificates_with_domains(&self) -> Vec<(EntryCertificate, QcDomain)> {
        self.entry_slots
            .iter()
            .flatten()
            .filter_map(|slot| slot.certificate().map(|cert| (cert, slot.domain())))
            .collect()
    }

    fn lock_view(&self) -> Option<u64> {
        self.locked_qc.as_ref().map(|qc| qc.view)
    }
}

/// A crash-safe [`VoteLogWriter`] backed by one small file.
#[derive(Debug)]
pub struct FileVoteLog {
    path: PathBuf,
    file: std::sync::Mutex<File>,
    /// The last record written, so a call that moves neither a watermark nor the
    /// lock costs no syscall -- a validator votes in the same view more than
    /// once per step in some paths, and fsync is not free.
    last: std::sync::Mutex<VoteRecord>,
    /// Set once the encoded record has been seen to exceed one sector.
    warned_size: std::sync::atomic::AtomicBool,
    /// The store's hold on the directory; none for a log opened by its path.
    lock: Option<Arc<DirLock>>,
}

impl FileVoteLog {
    /// Opens the log at `path`, or creates it holding the empty record. One
    /// of 0 bytes stays as it is: a start tells a loss by it.
    pub fn open(path: impl Into<PathBuf>) -> Result<Self, StoreError> {
        let path = path.into();
        if !path.exists() {
            create_vote_log(&path)?;
        }
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .map_err(io(&path))?;
        let log = Self {
            path,
            file: std::sync::Mutex::new(file),
            last: std::sync::Mutex::new(VoteRecord::EMPTY),
            warned_size: std::sync::atomic::AtomicBool::new(false),
            lock: None,
        };
        let seen = log.read_record()?;
        *log.last.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = seen;
        Ok(log)
    }

    /// The highest R1 and R2 views recorded, or `(0, 0)` for a new log.
    pub fn read(&self) -> Result<(u64, u64), StoreError> {
        let record = self.read_record()?;
        Ok((record.last_vote_view, record.last_commit_vote_view))
    }

    /// The whole record: both watermarks and the locked QC.
    pub fn read_record(&self) -> Result<VoteRecord, StoreError> {
        let mut file = self
            .file
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut buf = Vec::new();
        file.seek(SeekFrom::Start(0)).map_err(io(&self.path))?;
        file.read_to_end(&mut buf).map_err(io(&self.path))?;
        decode_record(&self.path, &buf)
    }
}

/// Parses `[vote][commit][qc_len][qc][crc32]`; bytes past the record are
/// ignored (the record is rewritten in place and may shrink).
fn decode_record(path: &Path, buf: &[u8]) -> Result<VoteRecord, StoreError> {
    let corrupt = || StoreError::CorruptVoteLog { path: path.to_path_buf() };
    // A brand-new (or zero-length) log is not corruption.
    if buf.is_empty() {
        return Ok(VoteRecord::EMPTY);
    }
    let u64_at = |at: usize| {
        buf.get(at..at + 8)
            .and_then(|b| b.try_into().ok())
            .map(u64::from_le_bytes)
    };
    let u32_at = |at: usize| {
        buf.get(at..at + 4)
            .and_then(|b| b.try_into().ok())
            .map(u32::from_le_bytes)
    };
    // The pre-lock format: exactly [vote][commit][crc32 over those 16].
    if buf.len() == LEGACY_RECORD_LEN {
        return match (u64_at(0), u64_at(8), u32_at(16)) {
            (Some(vote), Some(commit), Some(stored)) if stored == crc32(&buf[..16]) => {
                Ok(VoteRecord {
                    last_vote_view: vote,
                    last_commit_vote_view: commit,
                    locked_qc: None,
                    current_view: 0,
                    consecutive_timeouts: 0,
                    entry_slots: [None, None],
                })
            }
            _ => Err(corrupt()),
        };
    }
    let (Some(vote), Some(commit), Some(qc_len)) = (u64_at(0), u64_at(8), u32_at(16)) else {
        return Err(corrupt());
    };
    let qc_end = 20usize
        .checked_add(qc_len as usize)
        .ok_or_else(corrupt)?;
    let Some(stored) = u32_at(qc_end) else {
        return Err(corrupt());
    };
    if stored != crc32(&buf[..qc_end]) {
        return Err(corrupt());
    }
    let locked_qc: QuorumCertificate =
        bincode::deserialize(&buf[20..qc_end]).map_err(|_| corrupt())?;
    let current_view = decode_view_ext(buf, qc_end + 4);
    let consecutive_timeouts = if current_view > 0 {
        decode_timeouts_ext(buf, qc_end + 4 + VIEW_EXT_LEN)
    } else {
        0
    };
    Ok(VoteRecord {
        last_vote_view: vote,
        last_commit_vote_view: commit,
        locked_qc: Some(locked_qc),
        current_view,
        consecutive_timeouts,
        entry_slots: decode_entry_slots(buf),
    })
}

impl FileVoteLog {
    /// Writes the record (and `slot`, the entry slot that changed, at its
    /// fixed offset) and waits for both to reach the disk.
    fn write(&self, record: &VoteRecord, slot: Option<usize>) -> ConsensusResult<()> {
        let genesis;
        let qc = match &record.locked_qc {
            Some(qc) => qc,
            None => {
                genesis = QuorumCertificate::genesis();
                &genesis
            }
        };
        let encoded = bincode::serialize(qc)
            .map_err(|e| ConsensusError::VoteLogFsync(format!("encoding the locked QC: {e}")))?;
        let mut buf = Vec::with_capacity(24 + encoded.len());
        buf.extend_from_slice(&record.last_vote_view.to_le_bytes());
        buf.extend_from_slice(&record.last_commit_vote_view.to_le_bytes());
        buf.extend_from_slice(&(encoded.len() as u32).to_le_bytes());
        buf.extend_from_slice(&encoded);
        let crc = crc32(&buf);
        buf.extend_from_slice(&crc.to_le_bytes());
        if record.current_view > 0 {
            buf.extend_from_slice(VIEW_EXT_MAGIC);
            buf.extend_from_slice(&record.current_view.to_le_bytes());
            let crc = crc32(&buf);
            buf.extend_from_slice(&crc.to_le_bytes());
            if record.consecutive_timeouts > 0 {
                buf.extend_from_slice(TIMEOUTS_EXT_MAGIC);
                buf.extend_from_slice(&record.consecutive_timeouts.to_le_bytes());
                let crc = crc32(&buf);
                buf.extend_from_slice(&crc.to_le_bytes());
            }
        }
        if buf.len() > ENTRY_SLOT_BASE {
            // Unreachable within the codec's 4,096-validator cap; a record
            // this long would overwrite slot A.
            return Err(ConsensusError::VoteLogFsync(format!(
                "vote log record of {} bytes would reach the entry slots",
                buf.len()
            )));
        }
        let slot = match slot {
            Some(index) => {
                let Some(entry) = record.entry_slots[index].as_ref() else {
                    return Err(ConsensusError::VoteLogFsync("entry slot to write is empty".into()));
                };
                Some((ENTRY_SLOT_BASE + index * ENTRY_SLOT_SIZE, encode_entry_slot(index, entry)))
            }
            None => None,
        };
        if buf.len() > SECTOR_BYTES
            && !self
                .warned_size
                .swap(true, std::sync::atomic::Ordering::Relaxed)
        {
            // The in-place rewrite relies on one sector being written atomically.
            warn!(
                target: "n42.h2.store",
                len = buf.len(),
                "vote log record exceeds one sector; torn writes become possible",
            );
        }

        let vote = record.last_vote_view;
        let commit = record.last_commit_vote_view;
        let mut file = self
            .file
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let at = std::time::Instant::now();
        let written = file
            .seek(SeekFrom::Start(0))
            .and_then(|_| file.write_all(&buf))
            // v1.4 V14-1: the changed slot alone, at its own offset.
            .and_then(|()| match &slot {
                Some((offset, bytes)) => {
                    file.seek(SeekFrom::Start(*offset as u64)).and_then(|_| file.write_all(bytes))
                }
                None => Ok(()),
            })
            // sync_data rather than sync_all: file times are not needed, and
            // sync_data still flushes a size change when the record grows.
            // `N42_VOTE_LOG_NOSYNC=1` skips the sync: a bench knob that gives
            // up crash-safety of the vote log for a measurement of what the
            // sync costs on a disk seven execution layers are committing to.
            .and_then(|()| if vote_log_nosync() { Ok(()) } else { file.sync_data() })
            .map_err(n42_h2_consensus::vote_log::map_io_err);
        let took = at.elapsed();
        if took.as_millis() >= 3 {
            tracing::info!(target: "n42.h2.store", vote, commit, sync_ms = took.as_millis() as u64, "vote log sync was slow");
        }
        written
    }

    /// Raises a watermark, the current view or the lock, if the new value is
    /// higher. `locked_qc` `None` leaves the lock as it is. `timeouts` is the
    /// consecutive-timeout count of `view`; it is recorded only with a view
    /// that rises, and the count already held stays with the view it came
    /// with otherwise.
    fn advance(
        &self,
        vote: u64,
        commit: u64,
        view: u64,
        timeouts: u32,
        locked_qc: Option<&QuorumCertificate>,
        entry: Option<(&EntryCertificate, QcDomain)>,
    ) -> ConsensusResult<()> {
        let mut last = self
            .last
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let lock_rises = locked_qc
            .is_some_and(|qc| last.lock_view().is_none_or(|held| qc.view > held));
        let (entry_slots, slot) = match entry {
            Some((cert, domain)) => {
                let encoded = encode_entry_cert(cert, domain)
                    .map_err(|e| ConsensusError::VoteLogFsync(format!("encoding the entry certificate: {e}")))?;
                if encoded.len() > ENTRY_SLOT_MAX {
                    // Not journalled: E does not rise (the node answers no
                    // view request once it signs here), never a false E.
                    warn!(target: "n42.h2.store", len = encoded.len(), "entry certificate larger than its slot; view recorded without it");
                    (last.entry_slots.clone(), None)
                } else {
                    let (slots, index) = flip_entry_slot(&last.entry_slots, encoded);
                    (slots, Some(index))
                }
            }
            None => (last.entry_slots.clone(), None),
        };
        let next = VoteRecord {
            last_vote_view: last.last_vote_view.max(vote),
            last_commit_vote_view: last.last_commit_vote_view.max(commit),
            locked_qc: match locked_qc {
                Some(qc) if lock_rises => Some(qc.clone()),
                _ => last.locked_qc.clone(),
            },
            current_view: last.current_view.max(view),
            consecutive_timeouts: if view > last.current_view { timeouts } else { last.consecutive_timeouts },
            entry_slots,
        };
        if next.last_vote_view == last.last_vote_view
            && next.last_commit_vote_view == last.last_commit_vote_view
            && next.current_view == last.current_view
            && !lock_rises
            && slot.is_none()
        {
            // Already durable at this view or beyond. Rewriting the same value
            // would only cost an fsync on the signing path.
            return Ok(());
        }
        self.write(&next, slot)?;
        *last = next;
        Ok(())
    }
}

/// The current view in the extension at `at`, or 0 when there is none (a log
/// from an older build, or stale bytes past a shorter record).
fn decode_view_ext(buf: &[u8], at: usize) -> u64 {
    let Some(ext) = buf.get(at..at + VIEW_EXT_LEN) else {
        return 0;
    };
    if &ext[..8] != VIEW_EXT_MAGIC {
        return 0;
    }
    let stored = u32::from_le_bytes(ext[16..20].try_into().expect("4 bytes"));
    if stored != crc32(&buf[..at + 16]) {
        return 0;
    }
    u64::from_le_bytes(ext[8..16].try_into().expect("8 bytes"))
}

/// The consecutive-timeout count in the extension at `at` (right after a
/// valid current-view extension), or 0 when there is none (a log from an
/// older build, a count of 0, or stale bytes past a shorter record).
fn decode_timeouts_ext(buf: &[u8], at: usize) -> u32 {
    let Some(ext) = buf.get(at..at + TIMEOUTS_EXT_LEN) else {
        return 0;
    };
    if &ext[..8] != TIMEOUTS_EXT_MAGIC {
        return 0;
    }
    let (Ok(count), Ok(stored)) = (<[u8; 4]>::try_from(&ext[8..12]), <[u8; 4]>::try_from(&ext[12..16])) else {
        return 0;
    };
    if u32::from_le_bytes(stored) != crc32(&buf[..at + 12]) {
        return 0;
    }
    u32::from_le_bytes(count)
}

/// One slot's bytes: magic, index, seq, len, certificate, crc32.
fn encode_entry_slot(index: usize, slot: &EntrySlot) -> Vec<u8> {
    let mut out = Vec::with_capacity(ENTRY_SLOT_HEAD + slot.cert.len() + 4);
    out.extend_from_slice(ENTRY_SLOT_MAGIC);
    out.push(index as u8);
    out.extend_from_slice(&slot.seq.to_le_bytes());
    out.extend_from_slice(&(slot.cert.len() as u32).to_le_bytes());
    out.extend_from_slice(&slot.cert);
    let crc = crc32(&out);
    out.extend_from_slice(&crc.to_le_bytes());
    out
}

/// Reads both slots at their fixed offsets, fail-closed per slot: a slot
/// that is missing, torn, fails its checksum, sits at the wrong index or
/// does not decode is `None`. Never an error: a damaged entry record is the
/// first-upgrade state, not a refusal to start.
fn decode_entry_slots(buf: &[u8]) -> [Option<EntrySlot>; 2] {
    let read = |index: usize| -> Option<EntrySlot> {
        let at = ENTRY_SLOT_BASE + index * ENTRY_SLOT_SIZE;
        let head = buf.get(at..at + ENTRY_SLOT_HEAD)?;
        if &head[..8] != ENTRY_SLOT_MAGIC || usize::from(head[8]) != index {
            return None;
        }
        let seq = u64::from_le_bytes(head[9..17].try_into().ok()?);
        let len = u32::from_le_bytes(head[17..21].try_into().ok()?) as usize;
        if len == 0 || len > ENTRY_SLOT_MAX || seq == 0 {
            return None;
        }
        let end = at + ENTRY_SLOT_HEAD + len;
        let stored = u32::from_le_bytes(buf.get(end..end + 4)?.try_into().ok()?);
        if stored != crc32(&buf[at..end]) {
            return None;
        }
        let slot = EntrySlot { seq, cert: buf[at + ENTRY_SLOT_HEAD..end].to_vec() };
        slot.certificate().is_some().then_some(slot)
    };
    [read(0), read(1)]
}

/// The slots after writing `cert`, and the slot it went to: the empty one,
/// else the one with the older sequence number (the A/B flip), with the
/// next sequence number.
fn flip_entry_slot(slots: &[Option<EntrySlot>; 2], cert: Vec<u8>) -> ([Option<EntrySlot>; 2], usize) {
    let seq_of = |slot: &Option<EntrySlot>| slot.as_ref().map_or(0, |slot| slot.seq);
    let next_seq = seq_of(&slots[0]).max(seq_of(&slots[1])) + 1;
    let target = usize::from(seq_of(&slots[1]) < seq_of(&slots[0]));
    let mut next = slots.clone();
    next[target] = Some(EntrySlot { seq: next_seq, cert });
    (next, target)
}

/// Reads the vote-floor file at `path`.
pub(crate) fn read_vote_floor(path: &Path) -> Result<VoteFloorRecord, StoreError> {
    let raw = match std::fs::read(path) {
        Ok(raw) => raw,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(VoteFloorRecord::Absent),
        Err(error) => return Err(io(path)(error)),
    };
    let corrupt = || StoreError::CorruptVoteFloor { path: path.to_path_buf() };
    if raw.len() != VOTE_FLOOR_LEN || &raw[..8] != VOTE_FLOOR_MAGIC {
        return Err(corrupt());
    }
    let stored = u32::from_le_bytes(raw[17..21].try_into().expect("4 bytes"));
    if stored != crc32(&raw[..17]) {
        return Err(corrupt());
    }
    let floor = u64::from_le_bytes(raw[9..17].try_into().expect("8 bytes"));
    match raw[8] {
        0 if floor == 0 => Ok(VoteFloorRecord::NoFloor),
        1 => Ok(VoteFloorRecord::Set(floor)),
        2 => Ok(VoteFloorRecord::Lost(floor)),
        3 | 4 => Ok(VoteFloorRecord::Collected { floor, lost: raw[8] == 4 }),
        _ => Err(corrupt()),
    }
}

/// Writes the vote-floor file: a temporary file, synced, renamed, and the
/// directory synced, so a crash leaves the old record or the new one.
fn write_vote_floor(path: &Path, record: VoteFloorRecord) -> Result<(), StoreError> {
    let (state, floor) = match record {
        VoteFloorRecord::Absent => return Ok(()),
        VoteFloorRecord::NoFloor => (0u8, 0u64),
        VoteFloorRecord::Set(floor) => (1u8, floor),
        VoteFloorRecord::Lost(floor) => (2u8, floor),
        VoteFloorRecord::Collected { floor, lost } => (if lost { 4u8 } else { 3u8 }, floor),
    };
    let mut buf = Vec::with_capacity(VOTE_FLOOR_LEN);
    buf.extend_from_slice(VOTE_FLOOR_MAGIC);
    buf.push(state);
    buf.extend_from_slice(&floor.to_le_bytes());
    let crc = crc32(&buf);
    buf.extend_from_slice(&crc.to_le_bytes());
    replace_durably(path, &buf)
}

/// Puts `bytes` at `path`: a temporary file, synced, renamed, and the
/// directory synced, so a crash leaves the old file (or none) or the new one.
fn replace_durably(path: &Path, bytes: &[u8]) -> Result<(), StoreError> {
    #[cfg(test)]
    write_cut::next(path)?;
    let temp = path.with_extension("tmp");
    {
        let mut file = File::create(&temp).map_err(io(&temp))?;
        file.write_all(bytes).map_err(io(&temp))?;
        file.sync_all().map_err(io(&temp))?;
    }
    std::fs::rename(&temp, path).map_err(io(path))?;
    sync_parent(path)
}

/// Removes `path`, if it is there, and syncs the directory.
fn remove_durably(path: &Path) -> Result<(), StoreError> {
    #[cfg(test)]
    write_cut::next(path)?;
    match std::fs::remove_file(path) {
        Ok(()) => sync_parent(path),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(io(path)(error)),
    }
}

/// What `look` finds in the store of `dir`: of the directory itself, or of a copy
/// of it while a member has it.
#[cfg(test)]
pub(crate) fn looked_at<T>(dir: &Path, look: impl FnOnce(ConsensusStore) -> T) -> T {
    fn copy(from: &Path, to: &Path) {
        for entry in std::fs::read_dir(from).expect("read") {
            let (path, name) = entry.map(|entry| (entry.path(), entry.file_name())).expect("an entry");
            if path.is_dir() {
                std::fs::create_dir(to.join(&name)).expect("a dir");
                copy(&path, &to.join(&name));
            } else {
                std::fs::copy(&path, to.join(&name)).expect("copied");
            }
        }
    }
    match ConsensusStore::open(dir) {
        Err(StoreError::InUse { .. }) => {
            let there = tempfile::tempdir().expect("a dir");
            copy(dir, there.path());
            look(ConsensusStore::open(there.path()).expect("open"))
        }
        store => look(store.expect("open")),
    }
}

/// Cuts a start off after a number of its durable writes, for the tests of
/// their order: every later one fails and changes nothing.
#[cfg(test)]
pub(crate) mod write_cut {
    use std::cell::Cell;

    thread_local!(static LEFT: Cell<Option<usize>> = const { Cell::new(None) });

    /// Lets `writes` more durable writes of this thread through; `None` all.
    pub(crate) fn after(writes: Option<usize>) {
        LEFT.set(writes);
    }

    pub(super) fn next(path: &std::path::Path) -> Result<(), super::StoreError> {
        match LEFT.get() {
            Some(0) => Err(super::io(path)(std::io::Error::other("cut off here"))),
            left => {
                LEFT.set(left.map(|left| left - 1));
                Ok(())
            }
        }
    }
}

fn sync_parent(path: &Path) -> Result<(), StoreError> {
    match path.parent() {
        Some(dir) => File::open(dir).and_then(|dir| dir.sync_all()).map_err(io(dir)),
        None => Ok(()),
    }
}

/// Creates the vote log at `path` holding the empty record, unless one with
/// content is there. The form is the pre-lock one, which every build reads as
/// a log that recorded nothing.
fn create_vote_log(path: &Path) -> Result<(), StoreError> {
    if std::fs::metadata(path).is_ok_and(|meta| meta.len() > 0) {
        return Ok(());
    }
    let mut record = vec![0u8; LEGACY_RECORD_LEN - 4];
    record.extend_from_slice(&crc32(&record).to_le_bytes());
    replace_durably(path, &record)
}

/// Records `floor` in `dir`, never lowering one that was in force, and then
/// puts it in the place of the abstention mark: a floor file that is lost, or
/// an older copy put back, later on does not lower it.
fn settle_vote_floor(dir: &Path, floor: u64) -> Result<(), StoreError> {
    let path = dir.join(VOTE_FLOOR_FILE);
    let held = read_vote_floor(&path)?;
    let settled = VoteFloorRecord::Set(held.floor().map_or(floor, |held| held.max(floor)));
    if held != settled {
        write_vote_floor(&path, settled)?;
    }
    let mark = dir.join(VOTE_ABSTAIN_FILE);
    if read_vote_floor(&mark)? == settled { Ok(()) } else { write_vote_floor(&mark, settled) }
}

/// Records a floor collected from view reports in the vote-floor file of
/// `dir`, never lowering one that was in force, as one that does not end the
/// abstention. The abstention mark stays as it is.
fn record_collected(dir: &Path, floor: u64) -> Result<(), StoreError> {
    let path = dir.join(VOTE_FLOOR_FILE);
    let held = read_vote_floor(&path)?;
    let collected = VoteFloorRecord::Collected {
        floor: held.floor().map_or(floor, |held| held.max(floor)),
        lost: held.is_loss() || read_vote_floor(&dir.join(VOTE_ABSTAIN_FILE))?.is_loss(),
    };
    if held == collected { Ok(()) } else { write_vote_floor(&path, collected) }
}

/// Reads the vote-floor request at `path`: `None` when there is none.
fn read_vote_floor_request(path: &Path) -> Result<Option<u64>, StoreError> {
    let raw = match std::fs::read(path) {
        Ok(raw) => raw,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(io(path)(error)),
    };
    let corrupt = || StoreError::CorruptVoteFloorRequest { path: path.to_path_buf() };
    let text = std::str::from_utf8(&raw).map_err(|_| corrupt())?;
    let line = text.strip_suffix('\n').ok_or_else(corrupt)?;
    let view = line
        .strip_prefix(VOTE_FLOOR_REQUEST_TAG)
        .and_then(|rest| rest.strip_prefix(' '))
        .ok_or_else(corrupt)?;
    if view.is_empty() || !view.bytes().all(|b| b.is_ascii_digit()) {
        return Err(corrupt());
    }
    view.parse().map(Some).map_err(|_| corrupt())
}

/// Writes the vote-floor request: a temporary file, synced, renamed, and the
/// directory synced, so a crash leaves the old request (or none) or the new.
fn write_vote_floor_request(path: &Path, floor: u64) -> Result<(), StoreError> {
    replace_durably(path, format!("{VOTE_FLOOR_REQUEST_TAG} {floor}\n").as_bytes())
}

/// TEST ONLY: while a file of this name is in the store's directory, the vote
/// log refuses every view entry. Only a `test-hooks` build with debug
/// assertions knows it: with the profiles of this repository no release build
/// does, with that feature or without.
#[cfg(all(feature = "test-hooks", debug_assertions))]
pub const TEST_REFUSE_ENTRIES: &str = "test-refuse-view-entries";

impl FileVoteLog {
    /// TEST ONLY: the write of a view entry fails ([`TEST_REFUSE_ENTRIES`]).
    #[cfg(all(feature = "test-hooks", debug_assertions))]
    fn test_refuse_entry(&self) -> ConsensusResult<()> {
        let switch = self.path.with_file_name(TEST_REFUSE_ENTRIES);
        if switch.exists() {
            warn!(target: "n42.h2.store", switch = %switch.display(), "test switch: a view entry is not written");
            return Err(ConsensusError::VoteLogFsync("test switch".to_owned()));
        }
        Ok(())
    }
}

impl VoteLogWriter for FileVoteLog {
    fn record_vote_floor(&self, floor: u64) -> ConsensusResult<()> {
        // Beside the log, in the same directory. Rare (once per journal-less
        // start), so always synced.
        let dir = self.path.parent().unwrap_or_else(|| Path::new("."));
        settle_vote_floor(dir, floor).map_err(to_consensus_error).inspect_err(|error| {
            warn!(target: "n42.h2.store", %error, floor, "could not record the vote floor; it does not take effect");
        })
    }

    fn record_collected_floor(&self, floor: u64) -> ConsensusResult<()> {
        let dir = self.path.parent().unwrap_or_else(|| Path::new("."));
        record_collected(dir, floor).map_err(to_consensus_error).inspect_err(|error| {
            warn!(target: "n42.h2.store", %error, floor, "could not record the collected vote floor; it does not take effect");
        })
    }

    fn record_vote(&self, view: u64, locked_qc: &QuorumCertificate) -> ConsensusResult<()> {
        self.advance(view, 0, 0, 0, Some(locked_qc), None).inspect_err(|error| {
            // The engine aborts the vote on this, which is correct and worth
            // seeing: a node that cannot log is a node that must not sign.
            warn!(target: "n42.h2.store", %error, view, "could not record an R1 vote; the vote is aborted");
        })
    }

    fn record_commit_vote(&self, view: u64, locked_qc: &QuorumCertificate) -> ConsensusResult<()> {
        self.advance(0, view, 0, 0, Some(locked_qc), None).inspect_err(|error| {
            warn!(target: "n42.h2.store", %error, view, "could not record an R2 vote; the vote is aborted");
        })
    }

    fn record_timeout(&self, view: u64, locked_qc: &QuorumCertificate) -> ConsensusResult<()> {
        // Both watermarks in one record and one sync (E7a).
        self.advance(view, view, 0, 0, Some(locked_qc), None).inspect_err(|error| {
            warn!(target: "n42.h2.store", %error, view, "could not record a timeout; the timeout is not sent");
        })
    }

    fn record_lock(&self, locked_qc: &QuorumCertificate) -> ConsensusResult<()> {
        self.advance(0, 0, 0, 0, Some(locked_qc), None)
    }

    fn record_view(&self, view: u64) -> ConsensusResult<()> {
        self.record_view_with_timeouts(view, 0)
    }

    fn record_view_with_timeouts(&self, view: u64, consecutive_timeouts: u32) -> ConsensusResult<()> {
        // AM38 item 9: one record (and one sync) per view entered; the lock
        // and the watermarks are kept as they are. AM33: with the count the
        // view's timer arms with.
        #[cfg(all(feature = "test-hooks", debug_assertions))]
        self.test_refuse_entry()?;
        self.advance(0, 0, view, consecutive_timeouts, None, None)
            .inspect(|()| debug!(target: "n42.h2.store", view, consecutive_timeouts, "view entry persisted view={view}"))
            .inspect_err(|error| {
                warn!(target: "n42.h2.store", %error, view, "could not record the view entered; the view is not entered");
            })
    }

    fn record_view_entry(&self, view: u64, entry: &EntryCertificate) -> ConsensusResult<()> {
        self.record_view_entry_with_domain(view, entry, QcDomain::Unknown)
    }

    fn record_view_entry_with_domain(
        &self,
        view: u64,
        entry: &EntryCertificate,
        domain: QcDomain,
    ) -> ConsensusResult<()> {
        self.record_view_entry_with_timeouts(view, entry, domain, 0)
    }

    fn record_view_entry_with_timeouts(
        &self,
        view: u64,
        entry: &EntryCertificate,
        domain: QcDomain,
        consecutive_timeouts: u32,
    ) -> ConsensusResult<()> {
        // v1.4 V14-1: the view and the certificate it was entered by (with
        // its QC's signing domain), in one record and one sync, before
        // anything signed in the view is sent. AM33: with the count the
        // view's timer arms with.
        #[cfg(all(feature = "test-hooks", debug_assertions))]
        self.test_refuse_entry()?;
        self.advance(0, 0, view, consecutive_timeouts, None, Some((entry, domain)))
            .inspect(|()| {
                debug!(target: "n42.h2.store", view, kind = entry.kind_name(), cert_view = entry.view(),
                    "view entry persisted with its certificate view={view}")
            })
            .inspect_err(|error| {
                warn!(target: "n42.h2.store", %error, view, "could not record the view entered and its certificate; the view is not entered");
            })
    }
}

/// The validator's bench knobs that give up a voting safety property:
/// `N42_VOTE_BEFORE_IMPORT` votes without the import-gated checks (the
/// extends rule among them), `N42_VOTE_LOG_NOSYNC` lets a crash lose a vote
/// watermark and so permit a double vote.
pub const UNSAFE_VOTE_KNOBS: [&str; 2] = ["N42_VOTE_BEFORE_IMPORT", "N42_VOTE_LOG_NOSYNC"];

/// Why a validator must not start with the knobs `lookup` reads, or `None`
/// when it may: every [`UNSAFE_VOTE_KNOBS`] entry set to `1` needs the
/// operator's `N42_BENCH_UNSAFE=1`, as the ingest's trusting modes do
/// (audit 2026-10 round 2, R2-C3).
pub fn unsafe_vote_knob_refusal(lookup: impl Fn(&str) -> Option<String>) -> Option<String> {
    let set: Vec<&str> = UNSAFE_VOTE_KNOBS.iter().copied().filter(|knob| lookup(knob).as_deref() == Some("1")).collect();
    if set.is_empty() || lookup("N42_BENCH_UNSAFE").as_deref() == Some("1") {
        return None;
    }
    Some(format!(
        "{} give up a voting safety property; it is a benchmark setting and is unsafe on a real chain. Set N42_BENCH_UNSAFE=1 to run it anyway",
        set.join(" and ")
    ))
}

/// Whether the vote log skips its sync, by the variables `lookup` reads:
/// `N42_VOTE_LOG_NOSYNC=1`, acknowledged by `N42_BENCH_UNSAFE=1`.
fn vote_log_nosync_from(lookup: impl Fn(&str) -> Option<String>) -> bool {
    lookup("N42_VOTE_LOG_NOSYNC").as_deref() == Some("1") && lookup("N42_BENCH_UNSAFE").as_deref() == Some("1")
}

/// `N42_VOTE_LOG_NOSYNC`, read once.
fn vote_log_nosync() -> bool {
    static NOSYNC: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *NOSYNC.get_or_init(|| vote_log_nosync_from(|name| std::env::var(name).ok()))
}

/// A CRC-32 (IEEE).
///
/// Not for tamper resistance -- anyone who can write this file can write a valid
/// checksum. It is here to tell a torn or partially-written record from a whole
/// one, because those look identical otherwise and one of them causes a double
/// vote or a lost lock.
fn crc32(bytes: &[u8]) -> u32 {
    const POLYNOMIAL: u32 = 0xEDB8_8320;
    let mut crc = u32::MAX;
    for &byte in bytes {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (POLYNOMIAL & mask);
        }
    }
    !crc
}

/// Reads the state a running engine would need to be restored to.
pub fn checkpoint_from(engine: &n42_h2_consensus::ConsensusEngine) -> ConsensusCheckpoint {
    ConsensusCheckpoint {
        view: engine.current_view(),
        // AM35: the lock only once its block is durable here.
        locked_qc: engine.persistable_lock().clone(),
        last_committed_qc: engine.checkpoint_commit().clone(),
        consecutive_timeouts: engine.consecutive_timeouts(),
        last_voted_view: engine.last_voted_view(),
        last_commit_voted_view: engine.last_commit_voted_view(),
    }
}

/// The start check of a loaded checkpoint's last committed QC: the commit
/// domain of `profile` (zero changes hash) against `set`, the BLS
/// aggregate, the quorum and the bitmap -- the check every committed-head
/// source gets. The genesis sentinel (view 0) claims nothing and passes. A
/// QC that fails is corrupt local consensus state: `h2_validator` refuses
/// to start (exit 4, rebuild under R5). Reachable only from the local
/// checkpoint file.
pub fn check_restored_commit(
    checkpoint: &ConsensusCheckpoint,
    set: &n42_h2_consensus::ValidatorSet,
    profile: n42_h2_consensus::protocol::quorum::ConsensusSigningProfile,
) -> Result<(), String> {
    let qc = &checkpoint.last_committed_qc;
    if qc.view == 0 {
        return Ok(());
    }
    n42_h2_consensus::verify_commit_qc_with_profile(qc, set, &alloy_primitives::B256::ZERO, profile)
        .map_err(|err| err.to_string())
}

/// Maps a store error onto the consensus error type.
pub fn to_consensus_error(error: StoreError) -> ConsensusError {
    ConsensusError::VoteLogFsync(error.to_string())
}

/// Audit 2026-10 round 2 (R2-C3): the vote knobs that give up safety need the
/// operator's acknowledgement, and the log syncs without it.
#[cfg(test)]
mod unsafe_knob_tests {
    use super::*;

    fn env(pairs: &'static [(&'static str, &'static str)]) -> impl Fn(&str) -> Option<String> {
        move |name| pairs.iter().find(|(key, _)| *key == name).map(|(_, value)| (*value).to_owned())
    }

    #[test]
    fn the_unsafe_vote_knobs_need_the_bench_acknowledgement() {
        assert_eq!(unsafe_vote_knob_refusal(env(&[])), None);
        let refusal = unsafe_vote_knob_refusal(env(&[("N42_VOTE_BEFORE_IMPORT", "1")])).expect("refused");
        assert!(refusal.contains("N42_VOTE_BEFORE_IMPORT") && refusal.contains("N42_BENCH_UNSAFE=1"), "{refusal}");
        assert!(unsafe_vote_knob_refusal(env(&[("N42_VOTE_LOG_NOSYNC", "1")])).is_some());
        assert_eq!(unsafe_vote_knob_refusal(env(&[("N42_VOTE_LOG_NOSYNC", "1"), ("N42_BENCH_UNSAFE", "1")])), None);

        assert!(!vote_log_nosync_from(env(&[("N42_VOTE_LOG_NOSYNC", "1")])), "no sync skipped unacknowledged");
        assert!(vote_log_nosync_from(env(&[("N42_VOTE_LOG_NOSYNC", "1"), ("N42_BENCH_UNSAFE", "1")])));
    }
}

/// E7a: a Timeout raises both vote watermarks in the log, so a restarted node
/// casts no Round-1 vote and no commit vote in a view it timed out.
#[cfg(test)]
mod timeout_record_tests {
    use super::*;

    #[test]
    fn a_timeout_raises_both_watermarks_durably() {
        let dir = std::env::temp_dir().join(format!("n42-vote-log-timeout-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("scratch dir");
        let path = dir.join("votes");
        let genesis = QuorumCertificate::genesis();
        {
            let log = FileVoteLog::open(&path).expect("open");
            log.record_vote(3, &genesis).expect("a vote");
            log.record_timeout(5, &genesis).expect("a timeout");
            log.record_timeout(4, &genesis).expect("a lower timeout lowers nothing");
        }
        let reopened = FileVoteLog::open(&path).expect("reopen");
        assert_eq!(reopened.read().expect("read"), (5, 5));
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// v1.4 V14-1 (Q4): the QC signing domain rides in the entry slot as a
/// trailer after the certificate; the largest certificates at the
/// 4,096-validator cap fit a slot with it.
#[cfg(test)]
mod entry_domain_tests {
    use super::*;
    use alloy_primitives::B256;
    use n42_h2_primitives::consensus::{JoinCertificate, TimeoutCertificate};
    use n42_h2_primitives::BlsSecretKey;

    /// The codec's validator-set bound.
    const CAP: usize = 4096;

    fn scratch(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("n42-entry-domain-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("scratch dir");
        dir
    }

    fn full_qc(view: u64) -> QuorumCertificate {
        QuorumCertificate {
            view,
            block_hash: B256::repeat_byte(0x42),
            aggregate_signature: BlsSecretKey::key_gen(&[3u8; 32]).expect("key").sign(b"qc"),
            signers: std::iter::repeat_n(true, CAP).collect(),
        }
    }

    fn largest() -> [(EntryCertificate, QcDomain); 3] {
        let sig = BlsSecretKey::key_gen(&[4u8; 32]).expect("key").sign(b"cert");
        let worst_domain = QcDomain::Commit(B256::repeat_byte(0xff));
        let qc = full_qc(u64::MAX - 1);
        let tc = TimeoutCertificate {
            view: u64::MAX - 1,
            aggregate_signature: sig.clone(),
            signers: std::iter::repeat_n(true, CAP).collect(),
            high_qc: full_qc(u64::MAX - 2),
        };
        // f + 1 = 1,366 entries, each at a view of its own.
        let f_plus_1 = (CAP - 1) / 3 + 1;
        let jc = JoinCertificate::new((0..f_plus_1 as u32).map(|i| (i, u64::MAX - 1 - u64::from(i))).collect(), sig);
        [
            (EntryCertificate::Qc(qc), worst_domain),
            (EntryCertificate::Tc(tc), worst_domain),
            (EntryCertificate::Jc(jc), QcDomain::Unknown),
        ]
    }

    /// The coordinator's bound, kept as a test: at 4,096 validators the
    /// largest QC, TC and JC (with the largest domain trailer) fit the 64 KiB
    /// slot. Measured once: QC 678, TC 1,312, JC 16,508 bytes of bincode.
    #[test]
    fn the_largest_certificates_at_the_validator_cap_fit_an_entry_slot() {
        let mut sizes = Vec::new();
        for (cert, domain) in largest() {
            let bare = bincode::serialize(&cert).expect("encode").len();
            let slot = encode_entry_cert(&cert, domain).expect("encode").len();
            assert!(slot <= ENTRY_SLOT_MAX, "{}: {slot} bytes > slot {ENTRY_SLOT_MAX}", cert.kind_name());
            sizes.push((cert.kind_name(), bare, slot));
        }
        assert_eq!(
            sizes.iter().map(|&(kind, bare, _)| (kind, bare)).collect::<Vec<_>>(),
            vec![("QC", 678), ("TC", 1312), ("JC", 16_508)],
            "the measured sizes"
        );
        let jc = sizes[2].2;
        assert!(ENTRY_SLOT_MAX >= 3 * jc, "the JC uses under a third of the slot: {jc} of {ENTRY_SLOT_MAX}");
    }

    /// Each of them goes through the file and comes back with its domain.
    #[test]
    fn the_largest_certificates_round_trip_through_the_slots() {
        let dir = scratch("largest");
        let path = dir.join("votes");
        for (view, (cert, domain)) in (1u64..).zip(largest()) {
            {
                let log = FileVoteLog::open(&path).expect("open");
                log.record_view_entry_with_domain(view, &cert, domain).expect("written");
            }
            let record = FileVoteLog::open(&path).expect("reopen").read_record().expect("read");
            let back = record.entry_certificates_with_domains();
            let found = back.iter().find(|(c, _)| c.kind_name() == cert.kind_name() && c.view() == cert.view());
            assert_eq!(found.map(|(_, d)| *d), Some(domain), "{}", cert.kind_name());
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The trailer is additive both ways: a slot without it (a v1.4 journal
    /// from before the tag) reads Unknown, and a reader that predates it
    /// decodes the certificate and ignores the trailer.
    #[test]
    fn the_domain_trailer_is_additive_both_ways() {
        let cert = EntryCertificate::Qc(full_qc(9));
        let domain = QcDomain::Commit(B256::repeat_byte(7));
        let tagged = EntrySlot { seq: 1, cert: encode_entry_cert(&cert, domain).expect("encode") };
        assert_eq!(tagged.domain(), domain);
        let old_reader: EntryCertificate = bincode::deserialize(&tagged.cert).expect("an older reader decodes it");
        assert_eq!(bincode::serialize(&old_reader).expect("encode"), bincode::serialize(&cert).expect("encode"));

        let untagged = EntrySlot { seq: 1, cert: bincode::serialize(&cert).expect("encode") };
        assert_eq!(untagged.domain(), QcDomain::Unknown, "a missing tag is the safe reading");
        assert_eq!(
            encode_entry_cert(&cert, QcDomain::Unknown).expect("encode"),
            untagged.cert,
            "an unknown domain writes no trailer"
        );
        let mut garbled = tagged.cert;
        garbled.truncate(garbled.len() - 3);
        assert_eq!(EntrySlot { seq: 1, cert: garbled }.domain(), QcDomain::Unknown, "a torn trailer reads Unknown");

        // Through the file: record_view_entry (no domain) writes no trailer.
        let dir = scratch("additive");
        let path = dir.join("votes");
        {
            let log = FileVoteLog::open(&path).expect("open");
            log.record_view_entry(10, &cert).expect("written");
        }
        let record = FileVoteLog::open(&path).expect("reopen").read_record().expect("read");
        assert_eq!(record.entry_certificates_with_domains().len(), 1);
        assert_eq!(record.entry_certificates_with_domains()[0].1, QcDomain::Unknown);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod vote_floor_request_tests {
    use super::*;

    /// A fresh store directory, removed on drop.
    struct Scratch(PathBuf);

    impl Scratch {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("n42-vfreq-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).expect("scratch dir");
            Self(dir)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// A start with `operator` killed after the request write, before
    /// `floor_start`: what the request file holds then.
    fn killed_after_request(dir: &Path, operator: u64) {
        let store = ConsensusStore::open(dir).expect("open");
        store.begin_vote_floor_request(Some(operator)).expect("request");
        drop(store.vote_log().expect("the vote log"));
        assert_eq!(store.vote_floor_request().expect("request"), Some(operator));
        assert_eq!(store.vote_floor().expect("floor"), VoteFloorRecord::Absent);
    }

    fn refused(store: &ConsensusStore, operator: Option<u64>) -> StoreError {
        store.begin_vote_floor_request(operator).expect_err("refused")
    }

    #[test]
    fn no_floor_or_a_lower_one_is_refused_and_the_request_stays() {
        let dir = Scratch::new("refuse");
        killed_after_request(&dir.0, 100);
        let store = ConsensusStore::open(&dir.0).expect("reopen");
        for operator in [None, Some(0), Some(99)] {
            let err = refused(&store, operator);
            assert!(
                matches!(err, StoreError::VoteFloorRequestRefused { requested: 100, given, journal: None, .. } if given == operator),
                "{err}"
            );
            let text = err.to_string();
            assert!(text.contains("vote-floor-request") && text.contains("--consensus.vote-floor 100") && text.contains("move"), "{text}");
            assert_eq!(store.vote_floor_request().expect("request"), Some(100), "the request stays");
            assert_eq!(store.vote_floor().expect("floor"), VoteFloorRecord::Absent, "nothing journalled");
        }
    }

    #[test]
    fn the_same_floor_or_a_higher_one_is_accepted_and_the_request_removed_after_the_journal_write() {
        for (name, operator) in [("same", 100), ("higher", 150)] {
            let dir = Scratch::new(name);
            killed_after_request(&dir.0, 100);
            let store = ConsensusStore::open(&dir.0).expect("reopen");
            store.begin_vote_floor_request(Some(operator)).expect("accepted");
            assert_eq!(store.vote_floor_request().expect("request"), Some(operator), "still there before the journal write");
            assert!(store.load().expect("load").is_none(), "nothing signed yet");
            assert_eq!(store.floor_start(Some(operator), ElHead::GENESIS).expect("floor start"), FloorStart::Floor(operator));
            assert_eq!(store.vote_floor().expect("floor"), VoteFloorRecord::Set(operator));
            assert!(!store.vote_floor_request_path().exists(), "{name}: removed after the journal write");
            // A later plain restart keeps the floor and is not refused.
            drop(store);
            let store = ConsensusStore::open(&dir.0).expect("reopen");
            store.begin_vote_floor_request(None).expect("plain restart");
            assert_eq!(store.floor_start(None, ElHead::GENESIS).expect("start"), FloorStart::Floor(operator));
        }
    }

    #[test]
    fn a_floor_the_journal_already_holds_writes_no_request() {
        let dir = Scratch::new("held");
        let store = ConsensusStore::open(&dir.0).expect("open");
        store.begin_vote_floor_request(Some(50)).expect("request");
        drop(store.vote_log().expect("the vote log"));
        assert_eq!(store.floor_start(Some(50), ElHead::GENESIS).expect("start"), FloorStart::Floor(50));
        assert!(!store.vote_floor_request_path().exists());
        for operator in [Some(50), Some(40), None] {
            store.begin_vote_floor_request(operator).expect("nothing to request");
            assert!(!store.vote_floor_request_path().exists(), "{operator:?}: at or below the journal's floor");
        }
        store.begin_vote_floor_request(Some(60)).expect("a higher floor");
        assert_eq!(store.vote_floor_request().expect("request"), Some(60));
    }

    #[test]
    fn a_request_the_journal_already_covers_is_dropped() {
        let dir = Scratch::new("covered");
        let store = ConsensusStore::open(&dir.0).expect("open");
        drop(store.vote_log().expect("the vote log"));
        // Killed between the journal write and the removal.
        write_vote_floor(&dir.0.join(VOTE_FLOOR_FILE), VoteFloorRecord::Set(100)).expect("floor");
        write_vote_floor_request(&store.vote_floor_request_path(), 100).expect("request");
        drop(store);
        let store = ConsensusStore::open(&dir.0).expect("reopen");
        store.begin_vote_floor_request(None).expect("the journal holds it");
        assert_eq!(store.floor_start(None, ElHead::GENESIS).expect("start"), FloorStart::Floor(100));
        assert!(!store.vote_floor_request_path().exists());
    }

    /// The start takes the higher of the two locks on disk; the lower one is
    /// there to be read too, whichever file holds it.
    #[test]
    fn both_recorded_locks_are_read() {
        let lock = |view: u64| QuorumCertificate { view, block_hash: alloy_primitives::B256::with_last_byte(view as u8), ..QuorumCertificate::genesis() };
        for (checkpoint_lock, logged) in [(8, 10), (10, 8)] {
            let dir = Scratch::new("both-locks");
            let store = ConsensusStore::open(&dir.0).expect("open");
            assert!(store.recorded_locks().expect("nothing yet").is_empty());
            store.vote_log().expect("the vote log").record_vote(10, &lock(logged)).expect("recorded");
            store
                .save(&ConsensusCheckpoint {
                    view: 11,
                    locked_qc: lock(checkpoint_lock),
                    last_committed_qc: QuorumCertificate::genesis(),
                    consecutive_timeouts: 0,
                    last_voted_view: 0,
                    last_commit_voted_view: 0,
                })
                .expect("saved");
            assert_eq!(store.load().expect("loads").expect("a state").locked_qc.view, 10);
            let views: Vec<u64> = store.recorded_locks().expect("read").iter().map(|lock| lock.view).collect();
            assert_eq!(views, [checkpoint_lock, logged]);
        }
    }

    #[test]
    fn the_abstaining_sentinel_counts_as_no_floor() {
        let dir = Scratch::new("sentinel");
        let store = ConsensusStore::open(&dir.0).expect("open");
        drop(store.vote_log().expect("the vote log"));
        assert_eq!(store.floor_start(None, ElHead::GENESIS).expect("abstain"), FloorStart::Abstain);
        assert_eq!(store.vote_floor().expect("floor"), VoteFloorRecord::NoFloor);
        // A floored start on the abstaining journal is recorded, even at 0.
        drop(store);
        let store = ConsensusStore::open(&dir.0).expect("reopen");
        store.begin_vote_floor_request(Some(0)).expect("request 0");
        assert_eq!(store.vote_floor_request().expect("request"), Some(0));
        // Killed here: the journal still says "no floor", which does not
        // cover the request, so a plain restart is refused.
        drop(store);
        let store = ConsensusStore::open(&dir.0).expect("reopen");
        let err = refused(&store, None);
        assert!(matches!(err, StoreError::VoteFloorRequestRefused { requested: 0, given: None, journal: None, .. }), "{err}");
        assert_eq!(store.vote_floor().expect("floor"), VoteFloorRecord::NoFloor);
    }

    #[test]
    fn a_damaged_request_refuses_every_start() {
        let dir = Scratch::new("damaged");
        let store = ConsensusStore::open(&dir.0).expect("open");
        let path = store.vote_floor_request_path();
        for bytes in [
            &b""[..],
            b"N42-VOTE-FLOOR-REQUEST 100",
            b"N42-VOTE-FLOOR-REQUEST \n",
            b"N42-VOTE-FLOOR-REQUEST -1\n",
            b"N42-VOTE-FLOOR-REQUEST 1x\n",
            b"N42-VOTE-FLOOR-REQUEST  100\n",
            b"N42-VOTE-FLOOR-REQUEST 99999999999999999999\n",
            b"N42-VOTE-FLOOR 100\n",
            b"\xff\xfe\n",
        ] {
            std::fs::write(&path, bytes).expect("write");
            for operator in [None, Some(0), Some(100), Some(u64::MAX - 1)] {
                let err = refused(&store, operator);
                assert!(matches!(err, StoreError::CorruptVoteFloorRequest { .. }), "{bytes:?} {operator:?}: {err}");
                assert!(err.to_string().contains("vote-floor-request"), "{err}");
            }
            assert_eq!(std::fs::read(&path).expect("read"), bytes, "left as found");
        }
        std::fs::write(&path, b"N42-VOTE-FLOOR-REQUEST 100\n").expect("write");
        assert_eq!(store.vote_floor_request().expect("well formed"), Some(100));
    }
}
