// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The L leg's frame log (perf knob `N42_PERF_L=1`): every frame a voter
//! admits is appended to a per-node log under its datadir and made durable
//! by one writer with group `fdatasync`s back to back, so the AM35 commit
//! vote of a block whose frames were admitted earlier waits only for the
//! block's small compact record, not for its ~25 MB of frames
//! (`/data/n42-build/perf/gov5/DESIGN-L-leg-20261222.md` section 4, and the
//! coordinator's rulings of 2026-12-22).
//!
//! # Records and segments
//!
//! ```text
//! <datadir>/frame-log/seg-<8 digits>.flog   append-only, one writer
//! record := u32 magic "42FL" (LE 0x4C46_3234)
//!         | u32 len            payload bytes
//!         | [32] frame id      the frame root (n42_tx_types::frame_root)
//!         | [32] check         blake3(magic | len | id | payload)
//!         | payload            the frame as the ingest wire carried it
//! ```
//!
//! # Durability
//!
//! [`FrameLog::admit`] queues a frame for the writer (bounded: a full queue
//! blocks the admitting connection, which is the feed's backpressure). The
//! writer takes everything queued, writes it in one go, `fdatasync`s, and
//! only then puts the frames in the index (frame id -> segment, offset) and
//! moves the "durable up to" mark. So a frame in the index is a frame whose
//! record has been synced; the gate ([`FrameLog::check_and_pin`]) checks
//! both the index and the mark.
//!
//! # Recovery
//!
//! Nothing but the segments is trusted after a restart: [`FrameLog::open`]
//! scans them in order, rebuilds the index from the records it can read
//! whole and whose checksum matches, and syncs every segment it keeps
//! before any of its records counts as durable (a record read back whole
//! may only be in the page cache). A bad or short record in the last
//! segment is a torn tail and is cut there; one in any earlier segment
//! (synced whole before the next opened) is damage and refuses the start.
//! A new segment is started for the run.
//!
//! # Pruning
//!
//! A segment carries a pin: the highest block number that named one of its
//! frames at a passed gate. [`FrameLog::prune`] drops a segment only when
//! it is older than the newest [`FrameLogConfig::keep_segments`], its pin
//! is at or below the height that is both final and persisted by the
//! execution layer, and a passed gate has named a frame at least
//! `keep_segments` segments past it (inclusion has moved on: frames no
//! block has named yet are never dropped while blocks could still name
//! them; the log grows instead). Segments found at a restart are pinned at
//! [`RECOVERED_PIN`] until [`FrameLog::repin_recovered`] gives them the
//! highest journalled block number (every block voted on is journalled).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::{BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, TrySendError};
use std::sync::Arc;
use std::time::{Duration, Instant};

use alloy_primitives::B256;
use parking_lot::Mutex;
use tracing::{error, info, warn};

/// The perf knob that turns the L mode on: frame log, frame feed and the
/// compact-record journal behind the AM35 commit-vote gate. Off unless `1`
/// or `on`; refused on profile 1 (with every other `N42_*` variable).
pub const PERF_L_ENV: &str = "N42_PERF_L";

/// The frame log's directory under the validator's datadir.
pub const FRAME_LOG_DIR: &str = "frame-log";

/// A record's magic, little-endian "42FL".
pub const RECORD_MAGIC: u32 = 0x4C46_3234;

/// Bytes before a record's payload: magic, length, frame id, checksum.
pub const RECORD_HEADER: usize = 4 + 4 + 32 + 32;

/// The largest payload a record may carry (the ingest's frame bound is
/// 16 MiB; twice that is never a real frame).
pub const MAX_RECORD_PAYLOAD: usize = 32 << 20;

/// A frame payload's transaction count: its ingest wire header without
/// the flag bits (claims, attestations, fetch).
pub fn payload_tx_count(payload: &[u8]) -> u32 {
    payload.get(..4).map_or(0, |h| u32::from_le_bytes(h.try_into().expect("4 bytes")) & 0x1FFF_FFFF)
}

/// The pin of a segment found at a restart, until
/// [`FrameLog::repin_recovered`]: never pruned.
pub const RECOVERED_PIN: u64 = u64::MAX;

/// Reads a value of [`PERF_L_ENV`] (`None`: unset): off unless `1`/`on`;
/// `0`/`off` is off; anything else refuses the start.
pub fn parse_perf_l(value: Option<&str>) -> Result<bool, String> {
    match value {
        None | Some("0" | "off") => Ok(false),
        Some("1" | "on") => Ok(true),
        Some(other) => Err(format!("{PERF_L_ENV}={other:?}: expected 1, on, 0 or off")),
    }
}

/// [`parse_perf_l`] of the process environment.
pub fn perf_l_from_env() -> Result<bool, String> {
    match std::env::var(PERF_L_ENV) {
        Ok(value) => parse_perf_l(Some(&value)),
        Err(std::env::VarError::NotPresent) => parse_perf_l(None),
        Err(std::env::VarError::NotUnicode(_)) => Err(format!("{PERF_L_ENV}: not UTF-8")),
    }
}

/// The L mode's start-up refusals: never on profile 1; never without the
/// AM35 gate (`N42_PERF_AM35` off); a voting validator needs a datadir for
/// its frame log and journal. `am35` is the parsed `N42_PERF_AM35`
/// (`None` on profile 1, where AM35 is always on).
pub fn refuse_perf_l(
    l: bool,
    profile1: bool,
    am35: Option<bool>,
    observer: bool,
    datadir: Option<&str>,
) -> Result<(), String> {
    if !l {
        return Ok(());
    }
    if profile1 {
        return Err(format!("{PERF_L_ENV} is a perf knob and is refused on a profile-1 chain"));
    }
    if am35 == Some(false) {
        return Err(format!(
            "{PERF_L_ENV}=1 needs the AM35 commit-vote gate: N42_PERF_AM35=0/off is refused together with it"
        ));
    }
    if !observer && datadir.is_none() {
        return Err(format!("{PERF_L_ENV}=1: a validator needs --datadir (<datadir>/{FRAME_LOG_DIR})"));
    }
    Ok(())
}

/// The frame log's tunables.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameLogConfig {
    /// A segment is closed once it reaches this size (`N42_L_SEGMENT_MB`,
    /// default 1024).
    pub segment_bytes: u64,
    /// The newest segments never pruned (`N42_L_KEEP_SEGMENTS`, default 3).
    pub keep_segments: usize,
    /// The most bytes one group write takes before its sync
    /// (`N42_L_GROUP_MB`, default 64).
    pub max_group_bytes: usize,
    /// Frames admitted and not yet taken by the writer; a full queue blocks
    /// the admitting connection (`N42_L_QUEUE`, default 8192).
    pub queue_frames: usize,
    /// The statistics window (5 s).
    pub window: Duration,
    /// The backlog cap: the most bytes the log holds (segments plus queued
    /// records). At the cap a pushed frame is refused as busy (the flood is
    /// back-pressured); nothing unnamed is pruned to make room
    /// (`N42_L_LOG_MAX_GB`, default 40).
    pub max_log_bytes: u64,
}

impl Default for FrameLogConfig {
    fn default() -> Self {
        Self {
            segment_bytes: 1024 << 20,
            keep_segments: 3,
            max_group_bytes: 64 << 20,
            queue_frames: 8192,
            window: Duration::from_secs(5),
            max_log_bytes: 40 << 30,
        }
    }
}

impl FrameLogConfig {
    /// The defaults with the `N42_L_*` overrides of the environment.
    pub fn from_env() -> Result<Self, String> {
        fn num(name: &str) -> Result<Option<u64>, String> {
            match std::env::var(name) {
                Ok(value) => value.trim().parse::<u64>().map(Some).map_err(|err| format!("{name}={value:?}: {err}")),
                Err(_) => Ok(None),
            }
        }
        let mut cfg = Self::default();
        if let Some(mb) = num("N42_L_SEGMENT_MB")? {
            cfg.segment_bytes = mb.max(1) << 20;
        }
        if let Some(keep) = num("N42_L_KEEP_SEGMENTS")? {
            cfg.keep_segments = (keep as usize).max(1);
        }
        if let Some(mb) = num("N42_L_GROUP_MB")? {
            cfg.max_group_bytes = ((mb as usize).max(1)) << 20;
        }
        if let Some(queue) = num("N42_L_QUEUE")? {
            cfg.queue_frames = (queue as usize).max(1);
        }
        if let Some(gb) = num("N42_L_LOG_MAX_GB")? {
            cfg.max_log_bytes = gb.max(1) << 30;
        }
        Ok(cfg)
    }
}

/// Why a record could not be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordError {
    /// Fewer bytes than the record says (a torn tail).
    Short,
    /// The magic is wrong.
    Magic,
    /// The length is past [`MAX_RECORD_PAYLOAD`].
    Length,
    /// The checksum does not match.
    Checksum,
}

fn checksum(len: u32, id: &B256, payload: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&RECORD_MAGIC.to_le_bytes());
    hasher.update(&len.to_le_bytes());
    hasher.update(id.as_slice());
    hasher.update(payload);
    *hasher.finalize().as_bytes()
}

/// Appends one record for frame `id` with `payload` to `out`.
pub fn encode_record(id: &B256, payload: &[u8], out: &mut Vec<u8>) {
    let len = payload.len() as u32;
    out.reserve(RECORD_HEADER + payload.len());
    out.extend_from_slice(&RECORD_MAGIC.to_le_bytes());
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(id.as_slice());
    out.extend_from_slice(&checksum(len, id, payload));
    out.extend_from_slice(payload);
}

/// Reads the record at the start of `buf`: its frame id, payload and total
/// length.
pub fn decode_record(buf: &[u8]) -> Result<(B256, &[u8], usize), RecordError> {
    if buf.len() < RECORD_HEADER {
        return Err(RecordError::Short);
    }
    let magic = u32::from_le_bytes(buf[0..4].try_into().expect("4 bytes"));
    if magic != RECORD_MAGIC {
        return Err(RecordError::Magic);
    }
    let len = u32::from_le_bytes(buf[4..8].try_into().expect("4 bytes"));
    if len as usize > MAX_RECORD_PAYLOAD {
        return Err(RecordError::Length);
    }
    let id = B256::from_slice(&buf[8..40]);
    let end = RECORD_HEADER + len as usize;
    if buf.len() < end {
        return Err(RecordError::Short);
    }
    let payload = &buf[RECORD_HEADER..end];
    if checksum(len, &id, payload) != buf[40..72] {
        return Err(RecordError::Checksum);
    }
    Ok((id, payload, end))
}

/// A frame log error.
#[derive(Debug, thiserror::Error)]
pub enum FrameLogError {
    /// The file system refused.
    #[error("frame log {path}: {source}")]
    Io {
        /// The file or directory.
        path: PathBuf,
        /// The error.
        source: std::io::Error,
    },
    /// The writer has failed (a write or sync error) or stopped: nothing
    /// more becomes durable.
    #[error("frame log: the writer has failed; nothing more becomes durable")]
    Failed,
    /// A bad record in a segment that is not the log's last: damage, not a
    /// torn tail; the start is refused.
    #[error("frame log {path}: a bad record at offset {at} in a segment that is not the last; refusing to start (damage, not a torn tail)")]
    Corrupt {
        /// The segment.
        path: PathBuf,
        /// The bad record's offset.
        at: u64,
    },
    /// A payload past [`MAX_RECORD_PAYLOAD`] or empty.
    #[error("frame log: a payload of {0} bytes is refused")]
    Size(usize),
    /// The backlog cap is reached: the frame is refused as busy.
    #[error("frame log: busy, the backlog holds {held} bytes against a cap of {cap} (N42_L_LOG_MAX_GB)")]
    Busy {
        /// Bytes held.
        held: u64,
        /// The cap.
        cap: u64,
    },
}

fn io(path: &Path) -> impl FnOnce(std::io::Error) -> FrameLogError + '_ {
    move |source| FrameLogError::Io { path: path.to_owned(), source }
}

/// Packs a log position (segment, offset) so positions compare as numbers.
const fn pack(seg: u32, off: u64) -> u64 {
    ((seg as u64) << 40) | (off & ((1u64 << 40) - 1))
}

/// Where a durable frame's record is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Loc {
    /// The segment number.
    pub seg: u32,
    /// The record's offset in the segment.
    pub off: u64,
    /// The payload's length.
    pub len: u32,
    /// The frame's transaction count (its wire header's count).
    pub txs: u32,
}

impl Loc {
    const fn end(&self) -> u64 {
        pack(self.seg, self.off + RECORD_HEADER as u64 + self.len as u64)
    }
}

#[derive(Debug, Default)]
struct Segment {
    ids: Vec<B256>,
    pin: u64,
    bytes: u64,
}

#[derive(Debug, Default)]
struct State {
    /// Durable frames only: a frame enters once its record is synced.
    index: HashMap<B256, Loc>,
    /// Admitted, not yet durable.
    queued: HashSet<B256>,
    segments: BTreeMap<u32, Segment>,
    /// The segment the writer appends to.
    current: u32,
    /// The newest segment holding a frame a passed gate named: how far
    /// inclusion has got through the log. Frames are admitted in the
    /// order the flood offers them, so a segment `keep_segments` behind
    /// this holds no frame a later block is still likely to name.
    latest_named: u32,
    /// Bytes held: kept segments plus queued records (the backlog cap).
    log_bytes: u64,
    /// When the cap was last reported (once per window, loudly).
    busy_said: Option<Instant>,
}

/// Counters every 5 s window reads the deltas of.
#[derive(Debug, Default)]
pub struct FeedCounters {
    /// Frame bytes read from the feed (pushed frames).
    pub feed_in_bytes: AtomicU64,
    /// Frames read from the feed.
    pub feed_in_frames: AtomicU64,
    /// Frame bytes served to peers' fetches.
    pub fetch_out_bytes: AtomicU64,
    /// Frame bytes fetched from peers.
    pub fetch_in_bytes: AtomicU64,
    /// Frames refused at admission (attestation, size, a failed log).
    pub refused_frames: AtomicU64,
    /// Frames refused as busy at the backlog cap.
    pub busy_frames: AtomicU64,
}

struct Shared {
    dir: PathBuf,
    cfg: FrameLogConfig,
    state: Mutex<State>,
    mark: AtomicU64,
    failed: AtomicBool,
    notify: Arc<tokio::sync::Notify>,
    counters: FeedCounters,
    sender: Mutex<Option<SyncSender<Item>>>,
}

struct Item {
    id: B256,
    payload: Vec<u8>,
    at: Instant,
}

/// What [`FrameLog::admit`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admitted {
    /// Queued for the writer.
    Queued,
    /// Already durable or queued.
    Duplicate,
}

/// A frame's state here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameStatus {
    /// Its record is synced and indexed.
    Durable,
    /// Admitted, not synced yet.
    Pending,
    /// Not here.
    Missing,
}

/// The gate's answer for a block's frames.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GateCheck {
    /// Frames below the durable mark.
    pub durable: usize,
    /// Frames admitted and not yet synced.
    pub pending: Vec<B256>,
    /// Frames not here at all: to be fetched.
    pub missing: Vec<B256>,
    /// The log has failed: this block cannot be made durable here.
    pub failed: bool,
}

impl GateCheck {
    /// Every frame is durable (and the segments are pinned).
    pub const fn ready(&self) -> bool {
        !self.failed && self.pending.is_empty() && self.missing.is_empty()
    }
}

/// What [`FrameLog::open`] found.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Recovery {
    /// Segments kept.
    pub segments: usize,
    /// Frames indexed.
    pub frames: usize,
    /// Bytes cut off the last segment's torn tail.
    pub cut_bytes: u64,
}

/// The frame log: a cheap handle on the shared state and the writer.
#[derive(Clone)]
pub struct FrameLog {
    shared: Arc<Shared>,
}

impl std::fmt::Debug for FrameLog {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FrameLog").field("dir", &self.shared.dir).finish_non_exhaustive()
    }
}

fn segment_path(dir: &Path, seg: u32) -> PathBuf {
    dir.join(format!("seg-{seg:08}.flog"))
}

/// Every file sync's (path, length), for the power-loss test: what a
/// power cut keeps of a file is what was synced. A no-op outside tests.
#[cfg(test)]
pub(crate) static SYNCED: Mutex<Vec<(PathBuf, u64)>> = Mutex::new(Vec::new());

#[cfg(test)]
fn note_synced(path: &Path, len: u64) {
    SYNCED.lock().push((path.to_owned(), len));
}

#[cfg(not(test))]
const fn note_synced(_path: &Path, _len: u64) {}

fn sync_dir(dir: &Path) -> Result<(), FrameLogError> {
    File::open(dir).and_then(|d| d.sync_all()).map_err(io(dir))
}

/// Scans one segment: its good records' (id, loc), and the offset of the
/// first bad or short record (`None`: the whole file is good).
/// [`scan_segment`]'s answer: good records, the end of the last good one,
/// and where the first bad or short record starts.
type Scan = (Vec<(B256, Loc)>, u64, Option<u64>);

fn scan_segment(path: &Path, seg: u32) -> Result<Scan, FrameLogError> {
    let file = File::open(path).map_err(io(path))?;
    let size = file.metadata().map_err(io(path))?.len();
    let mut reader = BufReader::with_capacity(4 << 20, file);
    let mut found = Vec::new();
    let mut off = 0u64;
    let mut header = [0u8; RECORD_HEADER];
    let mut payload = Vec::new();
    loop {
        if off == size {
            return Ok((found, off, None));
        }
        if size - off < RECORD_HEADER as u64 {
            return Ok((found, off, Some(off)));
        }
        reader.read_exact(&mut header).map_err(io(path))?;
        let magic = u32::from_le_bytes(header[0..4].try_into().expect("4 bytes"));
        let len = u32::from_le_bytes(header[4..8].try_into().expect("4 bytes"));
        if magic != RECORD_MAGIC || len as usize > MAX_RECORD_PAYLOAD {
            return Ok((found, off, Some(off)));
        }
        if size - off - (RECORD_HEADER as u64) < u64::from(len) {
            return Ok((found, off, Some(off)));
        }
        payload.resize(len as usize, 0);
        reader.read_exact(&mut payload).map_err(io(path))?;
        let id = B256::from_slice(&header[8..40]);
        if checksum(len, &id, &payload) != header[40..72] {
            return Ok((found, off, Some(off)));
        }
        found.push((id, Loc { seg, off, len, txs: payload_tx_count(&payload) }));
        off += RECORD_HEADER as u64 + u64::from(len);
    }
}

impl FrameLog {
    /// Opens (or creates) the log in `dir`, rebuilds the index from the
    /// segments (cutting at the first bad or short record) and starts the
    /// writer on a fresh segment.
    pub fn open(dir: &Path, cfg: FrameLogConfig) -> Result<(Self, Recovery), FrameLogError> {
        std::fs::create_dir_all(dir).map_err(io(dir))?;
        let mut numbers = Vec::new();
        for entry in std::fs::read_dir(dir).map_err(io(dir))? {
            let entry = entry.map_err(io(dir))?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            if let Some(n) = name.strip_prefix("seg-").and_then(|r| r.strip_suffix(".flog")).and_then(|n| n.parse::<u32>().ok())
            {
                numbers.push(n);
            }
        }
        numbers.sort_unstable();
        let mut state = State::default();
        let mut recovery = Recovery::default();
        let mut cut = false;
        let last = numbers.last().copied();
        for &seg in &numbers {
            let path = segment_path(dir, seg);
            let (found, good_end, bad_at) = scan_segment(&path, seg)?;
            let file = OpenOptions::new().write(true).open(&path).map_err(io(&path))?;
            if let Some(at) = bad_at {
                // Every segment but a run's last was synced whole before the
                // next one opened: a bad record there is not a torn tail but
                // damage, and nothing after it is dropped to hide it.
                if Some(seg) != last {
                    return Err(FrameLogError::Corrupt { path, at });
                }
                let size = std::fs::metadata(&path).map_err(io(&path))?.len();
                file.set_len(at).map_err(io(&path))?;
                recovery.cut_bytes += size - at;
                cut = true;
                warn!(target: "n42.l", segment = seg, at, cut_bytes = size - at, "frame log: a torn tail in the last segment; cut there");
            }
            // Records that read back whole may still be only in the page
            // cache (a process killed before its group sync): synced here,
            // before any of them counts as durable.
            file.sync_all().map_err(io(&path))?;
            note_synced(&path, good_end);
            let segment = state.segments.entry(seg).or_default();
            segment.pin = RECOVERED_PIN;
            segment.bytes = good_end;
            state.log_bytes += good_end;
            for (id, loc) in found {
                if state.index.insert(id, loc).is_none() {
                    segment.ids.push(id);
                }
            }
        }
        if cut || !numbers.is_empty() {
            sync_dir(dir)?;
        }
        recovery.segments = state.segments.len();
        recovery.frames = state.index.len();
        let current = numbers.last().map_or(1, |n| n + 1);
        let path = segment_path(dir, current);
        let file = OpenOptions::new().create(true).append(true).open(&path).map_err(io(&path))?;
        sync_dir(dir)?;
        state.current = current;
        state.segments.insert(current, Segment::default());
        let (tx, rx) = std::sync::mpsc::sync_channel(cfg.queue_frames);
        let shared = Arc::new(Shared {
            dir: dir.to_owned(),
            cfg,
            state: Mutex::new(state),
            mark: AtomicU64::new(pack(current, 0)),
            failed: AtomicBool::new(false),
            notify: Arc::new(tokio::sync::Notify::new()),
            counters: FeedCounters::default(),
            sender: Mutex::new(Some(tx)),
        });
        let writer = Arc::clone(&shared);
        std::thread::Builder::new()
            .name("n42-frame-log".into())
            .spawn(move || run_writer(&writer, rx, file, current))
            .map_err(io(dir))?;
        Ok((Self { shared }, recovery))
    }

    /// The directory.
    pub fn dir(&self) -> &Path {
        &self.shared.dir
    }

    /// The feed counters, bumped by the feed server and the fetches.
    pub fn counters(&self) -> &FeedCounters {
        &self.shared.counters
    }

    /// Notified after every group sync (and when the writer fails), so a
    /// loop waiting on a block's frames is woken.
    pub fn notifier(&self) -> Arc<tokio::sync::Notify> {
        Arc::clone(&self.shared.notify)
    }

    /// Whether the writer has failed.
    pub fn failed(&self) -> bool {
        self.shared.failed.load(Ordering::Acquire)
    }

    /// The durable mark (packed segment << 40 | offset).
    pub fn durable_mark(&self) -> u64 {
        self.shared.mark.load(Ordering::Acquire)
    }

    /// Admits one frame: queued for the writer unless it is here already.
    /// Blocks while the writer's queue is full (the feed's backpressure).
    pub fn admit(&self, id: B256, payload: Vec<u8>) -> Result<Admitted, FrameLogError> {
        self.admit_capped(id, payload, true)
    }

    /// [`Self::admit`] past the backlog cap: for a frame fetched because a
    /// block names it (bounded by the blocks; refusing it could keep the
    /// gate that would let the log shrink from ever passing).
    pub fn admit_named(&self, id: B256, payload: Vec<u8>) -> Result<Admitted, FrameLogError> {
        self.admit_capped(id, payload, false)
    }

    fn admit_capped(&self, id: B256, payload: Vec<u8>, capped: bool) -> Result<Admitted, FrameLogError> {
        if payload.is_empty() || payload.len() > MAX_RECORD_PAYLOAD {
            return Err(FrameLogError::Size(payload.len()));
        }
        if self.failed() {
            return Err(FrameLogError::Failed);
        }
        {
            let mut state = self.shared.state.lock();
            if state.index.contains_key(&id) || state.queued.contains(&id) {
                return Ok(Admitted::Duplicate);
            }
            let rec = (RECORD_HEADER + payload.len()) as u64;
            let cap = self.shared.cfg.max_log_bytes;
            if capped && state.log_bytes + rec > cap {
                let held = state.log_bytes;
                self.shared.counters.busy_frames.fetch_add(1, Ordering::Relaxed);
                metrics::counter!("n42_l_backlog_busy_frames_total").increment(1);
                if state.busy_said.is_none_or(|at| at.elapsed() >= self.shared.cfg.window) {
                    state.busy_said = Some(Instant::now());
                    error!(
                        target: "n42.l",
                        held_gb = format!("{:.1}", held as f64 / f64::from(1u32 << 30)),
                        cap_gb = cap >> 30,
                        busy_total = self.shared.counters.busy_frames.load(Ordering::Relaxed),
                        latest_named_segment = state.latest_named,
                        "frame log at its backlog cap (N42_L_LOG_MAX_GB): pushed frames refused as busy, flood back-pressured; no gate is naming frames"
                    );
                }
                return Err(FrameLogError::Busy { held, cap });
            }
            state.log_bytes += rec;
            state.queued.insert(id);
        }
        let rec = (RECORD_HEADER + payload.len()) as u64;
        let unqueue = || {
            let mut state = self.shared.state.lock();
            state.queued.remove(&id);
            state.log_bytes = state.log_bytes.saturating_sub(rec);
        };
        let Some(sender) = self.shared.sender.lock().clone() else {
            unqueue();
            return Err(FrameLogError::Failed);
        };
        let item = Item { id, payload, at: Instant::now() };
        let sent = match sender.try_send(item) {
            Ok(()) => Ok(()),
            Err(TrySendError::Full(item)) => sender.send(item).map_err(|_| ()),
            Err(TrySendError::Disconnected(_)) => Err(()),
        };
        if sent.is_err() {
            unqueue();
            return Err(FrameLogError::Failed);
        }
        Ok(Admitted::Queued)
    }

    /// One frame's state.
    pub fn status(&self, id: &B256) -> FrameStatus {
        let state = self.shared.state.lock();
        let mark = self.durable_mark();
        match state.index.get(id) {
            Some(loc) if loc.end() <= mark => FrameStatus::Durable,
            Some(_) => FrameStatus::Pending,
            None if state.queued.contains(id) => FrameStatus::Pending,
            None => FrameStatus::Missing,
        }
    }

    /// The gate on a block's frames: every one durable (in the index and
    /// below the mark)? When so, the segments holding them are pinned at
    /// `number` in the same hold, so none of them can be pruned before
    /// `number` is final and persisted.
    pub fn check_and_pin(&self, ids: &[B256], number: u64) -> GateCheck {
        let mut check = GateCheck { failed: self.failed(), ..GateCheck::default() };
        let mut state = self.shared.state.lock();
        let mark = self.durable_mark();
        let mut segs: Vec<u32> = Vec::new();
        for id in ids {
            match state.index.get(id) {
                Some(loc) if loc.end() <= mark => {
                    check.durable += 1;
                    if segs.last() != Some(&loc.seg) {
                        segs.push(loc.seg);
                    }
                }
                Some(_) => check.pending.push(*id),
                None if state.queued.contains(id) => check.pending.push(*id),
                None => check.missing.push(*id),
            }
        }
        if check.ready() {
            for seg in segs {
                // A recovered segment keeps its never-prune pin until
                // `repin_recovered`; any other one takes the highest number.
                if let Some(segment) = state.segments.get_mut(&seg)
                    && segment.pin != RECOVERED_PIN
                    && segment.pin < number
                {
                    segment.pin = number;
                }
            }
        }
        check
    }

    /// A durable frame's payload, read back from its segment.
    pub fn read(&self, id: &B256) -> Option<Vec<u8>> {
        use std::os::unix::fs::FileExt;
        let loc = {
            let state = self.shared.state.lock();
            let loc = *state.index.get(id)?;
            if loc.end() > self.durable_mark() {
                return None;
            }
            loc
        };
        let path = segment_path(&self.shared.dir, loc.seg);
        let file = File::open(path).ok()?;
        let mut buf = vec![0u8; RECORD_HEADER + loc.len as usize];
        file.read_exact_at(&mut buf, loc.off).ok()?;
        match decode_record(&buf) {
            Ok((got, payload, _)) if got == *id => Some(payload.to_vec()),
            _ => None,
        }
    }

    /// Each durable frame's transaction count (`None`: not durable here).
    pub fn tx_counts(&self, ids: &[B256]) -> Vec<Option<u32>> {
        let state = self.shared.state.lock();
        let mark = self.durable_mark();
        ids.iter().map(|id| state.index.get(id).filter(|loc| loc.end() <= mark).map(|loc| loc.txs)).collect()
    }

    /// Moves the inclusion marker to the newest segment holding one of
    /// `ids`: called once a block naming them has passed its root check,
    /// never before (a block that fails it does not move inclusion).
    pub fn note_included(&self, ids: &[B256]) {
        let mut state = self.shared.state.lock();
        let newest = ids.iter().filter_map(|id| state.index.get(id).map(|loc| loc.seg)).max();
        if let Some(newest) = newest {
            state.latest_named = state.latest_named.max(newest);
        }
    }

    /// The inclusion marker (tests).
    #[cfg(test)]
    pub(crate) fn latest_named_for_test(&self) -> u32 {
        self.shared.state.lock().latest_named
    }

    /// Bytes the log holds against its backlog cap (segments + queued).
    pub fn held_bytes(&self) -> u64 {
        self.shared.state.lock().log_bytes
    }

    /// Gives every segment found at the restart (pinned at
    /// [`RECOVERED_PIN`]) the pin `height`: the highest block number a vote
    /// before the restart may have named (the journal's highest).
    pub fn repin_recovered(&self, height: u64) {
        let mut state = self.shared.state.lock();
        for segment in state.segments.values_mut() {
            if segment.pin == RECOVERED_PIN {
                segment.pin = height;
            }
        }
    }

    /// Drops the segments older than the newest `keep_segments` whose pin is
    /// at or below `safe_height` (final and persisted by the execution
    /// layer) and that inclusion has passed by at least `keep_segments`
    /// segments (a passed gate named a frame that far beyond them).
    /// Returns the segments removed.
    pub fn prune(&self, safe_height: u64) -> Vec<u32> {
        let mut removed = Vec::new();
        let mut state = self.shared.state.lock();
        let keep = self.shared.cfg.keep_segments.max(1);
        let numbers: Vec<u32> = state.segments.keys().copied().collect();
        let candidates = numbers.len().saturating_sub(keep);
        for seg in numbers.into_iter().take(candidates) {
            if seg == state.current {
                continue;
            }
            let Some(segment) = state.segments.get(&seg) else { continue };
            if segment.pin == RECOVERED_PIN || segment.pin > safe_height {
                continue;
            }
            // Never ahead of inclusion: a segment whose frames no block has
            // named yet (or only some of them) waits until blocks name frames
            // `keep` segments past it. Unnamed frames the flood is still
            // ahead with are kept, and the log grows instead (no drop).
            if u64::from(seg) + keep as u64 > u64::from(state.latest_named) {
                continue;
            }
            let path = segment_path(&self.shared.dir, seg);
            if let Err(err) = std::fs::remove_file(&path)
                && err.kind() != std::io::ErrorKind::NotFound
            {
                warn!(target: "n42.l", segment = seg, %err, "frame log: could not delete a pruned segment");
                continue;
            }
            if let Some(segment) = state.segments.remove(&seg) {
                state.log_bytes = state.log_bytes.saturating_sub(segment.bytes);
                for id in segment.ids {
                    if state.index.get(&id).is_some_and(|loc| loc.seg == seg) {
                        state.index.remove(&id);
                    }
                }
            }
            removed.push(seg);
        }
        removed
    }

    /// Segment numbers held, oldest first.
    pub fn segments(&self) -> Vec<u32> {
        self.shared.state.lock().segments.keys().copied().collect()
    }

    /// Durable frames indexed.
    pub fn len(&self) -> usize {
        self.shared.state.lock().index.len()
    }

    /// Whether no frame is indexed.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Frames admitted and not yet durable.
    pub fn queued(&self) -> usize {
        self.shared.state.lock().queued.len()
    }

    /// Stops the writer (tests): frames queued after this are refused.
    pub fn close(&self) {
        self.shared.sender.lock().take();
    }

    #[cfg(test)]
    pub(crate) fn fail_for_test(&self) {
        self.shared.failed.store(true, Ordering::Release);
        self.close();
    }
}

/// One 5 s window's figures, logged and reset by the writer.
#[derive(Default)]
struct Window {
    frames: u64,
    bytes: u64,
    sync_ms: Vec<f64>,
    lag_ms: Vec<f64>,
    feed_in: u64,
    fetch_out: u64,
    fetch_in: u64,
}

fn p50_max(values: &mut [f64]) -> (f64, f64) {
    if values.is_empty() {
        return (0.0, 0.0);
    }
    values.sort_by(f64::total_cmp);
    (values[values.len() / 2], values[values.len() - 1])
}

fn fail(shared: &Shared, what: &str, err: &std::io::Error) {
    error!(target: "n42.l", %err, what, "frame log: the writer failed; no frame becomes durable from here, and no block that names one gets a commit vote");
    shared.failed.store(true, Ordering::Release);
    shared.sender.lock().take();
    shared.notify.notify_one();
}

#[allow(clippy::needless_pass_by_value)] // the receiver and file belong to the thread
fn run_writer(shared: &Shared, rx: Receiver<Item>, mut file: File, mut seg: u32) {
    let cfg = shared.cfg;
    let mut off = 0u64;
    let mut buf: Vec<u8> = Vec::with_capacity(cfg.max_group_bytes + (1 << 20));
    let mut window = Window::default();
    let mut window_start = Instant::now();
    let mut last_feed_in = 0u64;
    let mut last_fetch_out = 0u64;
    let mut last_fetch_in = 0u64;
    loop {
        let wait = cfg.window.saturating_sub(window_start.elapsed());
        let first = match rx.recv_timeout(wait.max(Duration::from_millis(1))) {
            Ok(item) => Some(item),
            Err(RecvTimeoutError::Timeout) => None,
            Err(RecvTimeoutError::Disconnected) => break,
        };
        if window_start.elapsed() >= cfg.window {
            let c = &shared.counters;
            let feed_in = c.feed_in_bytes.load(Ordering::Relaxed);
            let fetch_out = c.fetch_out_bytes.load(Ordering::Relaxed);
            let fetch_in = c.fetch_in_bytes.load(Ordering::Relaxed);
            window.feed_in = feed_in - last_feed_in;
            window.fetch_out = fetch_out - last_fetch_out;
            window.fetch_in = fetch_in - last_fetch_in;
            (last_feed_in, last_fetch_out, last_fetch_in) = (feed_in, fetch_out, fetch_in);
            log_window(shared, &mut window, window_start.elapsed());
            window = Window::default();
            window_start = Instant::now();
        }
        let Some(first) = first else { continue };
        let mut group = vec![first];
        let mut group_bytes = group[0].payload.len();
        while group_bytes < cfg.max_group_bytes {
            match rx.try_recv() {
                Ok(item) => {
                    group_bytes += item.payload.len();
                    group.push(item);
                }
                Err(_) => break,
            }
        }
        let oldest = group.iter().map(|item| item.at).min().unwrap_or_else(Instant::now);
        let sync_start = Instant::now();
        let mut placed: Vec<(B256, Loc)> = Vec::with_capacity(group.len());
        let mut rolled: Vec<u32> = Vec::new();
        buf.clear();
        for item in &group {
            let rec = (RECORD_HEADER + item.payload.len()) as u64;
            if off > 0 && off + rec > cfg.segment_bytes {
                // Close this segment: what is buffered goes in it, synced.
                if let Err(err) = file.write_all(&buf).and_then(|()| file.sync_data()) {
                    return fail(shared, "write before a segment roll", &err);
                }
                note_synced(&segment_path(&shared.dir, seg), off);
                buf.clear();
                seg += 1;
                let path = segment_path(&shared.dir, seg);
                file = match OpenOptions::new().create(true).append(true).open(&path) {
                    Ok(file) => file,
                    Err(err) => return fail(shared, "open a new segment", &err),
                };
                if let Err(err) = File::open(&shared.dir).and_then(|d| d.sync_all()) {
                    return fail(shared, "sync the directory", &err);
                }
                off = 0;
                rolled.push(seg);
            }
            placed.push((item.id, Loc { seg, off, len: item.payload.len() as u32, txs: payload_tx_count(&item.payload) }));
            encode_record(&item.id, &item.payload, &mut buf);
            off += rec;
        }
        if let Err(err) = file.write_all(&buf).and_then(|()| file.sync_data()) {
            return fail(shared, "group write and sync", &err);
        }
        note_synced(&segment_path(&shared.dir, seg), off);
        let synced = Instant::now();
        {
            let mut state = shared.state.lock();
            for new in &rolled {
                state.segments.entry(*new).or_default();
                state.current = *new;
            }
            for (id, loc) in &placed {
                state.queued.remove(id);
                if !state.index.contains_key(id) {
                    state.index.insert(*id, *loc);
                    if let Some(segment) = state.segments.get_mut(&loc.seg) {
                        segment.ids.push(*id);
                        segment.bytes = loc.off + RECORD_HEADER as u64 + u64::from(loc.len);
                    }
                }
            }
            shared.mark.store(pack(seg, off), Ordering::Release);
        }
        shared.notify.notify_one();
        let sync_ms = synced.duration_since(sync_start).as_secs_f64() * 1e3;
        let lag_ms = synced.duration_since(oldest).as_secs_f64() * 1e3;
        window.frames += group.len() as u64;
        window.bytes += group_bytes as u64;
        window.sync_ms.push(sync_ms);
        window.lag_ms.push(lag_ms);
        metrics::counter!("n42_l_frames_appended_total").increment(group.len() as u64);
        metrics::counter!("n42_l_bytes_appended_total").increment(group_bytes as u64);
        metrics::counter!("n42_l_group_syncs_total").increment(1);
        metrics::histogram!("n42_l_group_sync_seconds").record(sync_ms / 1e3);
        metrics::histogram!("n42_l_durable_mark_lag_seconds").record(lag_ms / 1e3);
    }
}

fn log_window(shared: &Shared, window: &mut Window, elapsed: Duration) {
    let secs = elapsed.as_secs_f64().max(1e-3);
    let (sync_p50, sync_max) = p50_max(&mut window.sync_ms);
    let (lag_p50, lag_max) = p50_max(&mut window.lag_ms);
    let (frames, segments, queued, held) = {
        let state = shared.state.lock();
        (state.index.len(), state.segments.len(), state.queued.len(), state.log_bytes)
    };
    metrics::gauge!("n42_l_log_held_bytes").set(held as f64);
    let mb = |bytes: u64| bytes as f64 / 1e6;
    metrics::counter!("n42_l_feed_in_bytes_total").increment(window.feed_in);
    metrics::counter!("n42_l_feed_out_bytes_total").increment(window.fetch_out);
    metrics::counter!("n42_l_fetch_in_bytes_total").increment(window.fetch_in);
    if window.frames == 0 && window.feed_in == 0 && window.fetch_out == 0 && window.fetch_in == 0 {
        return;
    }
    info!(
        target: "n42.l",
        secs = format!("{secs:.1}"),
        frames = window.frames,
        mb = format!("{:.1}", mb(window.bytes)),
        mb_s = format!("{:.1}", mb(window.bytes) / secs),
        syncs = window.sync_ms.len(),
        sync_ms_p50 = format!("{sync_p50:.2}"),
        sync_ms_max = format!("{sync_max:.2}"),
        mark_lag_ms_p50 = format!("{lag_p50:.2}"),
        mark_lag_ms_max = format!("{lag_max:.2}"),
        queued,
        feed_in_mb_s = format!("{:.1}", mb(window.feed_in) / secs),
        feed_out_mb_s = format!("{:.1}", mb(window.fetch_out) / secs),
        fetch_in_mb_s = format!("{:.1}", mb(window.fetch_in) / secs),
        indexed = frames,
        segments,
        held_gb = format!("{:.2}", held as f64 / f64::from(1u32 << 30)),
        busy_total = shared.counters.busy_frames.load(Ordering::Relaxed),
        "L frame log window"
    );
}

#[cfg(test)]
#[path = "frame_log_tests.rs"]
mod tests;
