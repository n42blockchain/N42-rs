// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Judging a block body before it is passed on or handed up (profile 1).
//!
//! In order: the length, the header alone (its fixed fields, its gas limit,
//! the address of the proposer of its own view, then that proposer's seal),
//! the lists within the chain's [`BodyLimits`](n42_h2_consensus::BodyLimits),
//! then every list against the header. A seal is checked once per header hash;
//! the hash covers the seal, so a verdict says nothing of another copy. The
//! proposer comes from the chain's schedule, so a block proposed again in a
//! later view, header and seal unchanged, is judged as it was the first time.
//!
//! The work runs on the blocking pool, never on the task that takes votes and
//! timeouts: [`RUNNING_MAX`] bodies at a time, at most [`RUNNING_PER_PEER`] of
//! one peer, the peers in turn. What the start of a body shows to be wrong
//! takes no place among them. A peer has at most [`GOSSIPED_PER_PEER`]
//! gossiped, [`PUSHES_PER_PEER`] pushed and [`Room::peer`] bytes here; past that
//! the block gives way, never the peer: it is dropped, which marks nobody, and
//! comes by hash when a message names it. Bodies this node asked for have a
//! bound of their own ([`ANSWER_BYTES`], [`FIRST_ANSWER_BYTES`]) and go first
//! of their peer's. What was found good is handed up decoded, so nobody above
//! reads the lists or computes their roots again.
//!
//! The topic passes on a block of a view inside the [`ViewWindow`], once per
//! header hash, whatever the encoding it comes in, and [`PASSED_PER_VIEW`] of a
//! view at most. Any other is ignored before it takes a place and marks nobody.
//! Pushes and answers know no window.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use alloy_primitives::{keccak256, Address, Bytes, B256};
use alloy_rlp::Decodable as _;
use libp2p::{gossipsub, PeerId};
use n42_h2_consensus::{HeaderRules, N42Header, ValidatorInfo};
use tokio::sync::mpsc;

use crate::block_gossip::{HeaderProfile, RawGossipBlock};
use crate::validate::CommitViewHint;

/// Bodies judged at the same time.
const RUNNING_MAX: usize = 4;
/// Of these, bodies one peer brought.
const RUNNING_PER_PEER: usize = 2;
/// Pushed bodies of one peer judged or waiting. A leader pushes one a view.
const PUSHES_PER_PEER: usize = 8;
/// Gossiped bodies of one peer judged or waiting. A peer passes on one a view.
const GOSSIPED_PER_PEER: usize = 16;
/// Bytes of the bodies nobody asked for, judged or waiting. One that came
/// compressed counts with what it expands to as well.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Room {
    /// Of all peers.
    all: usize,
    /// Of one peer.
    peer: usize,
    /// A peer's first body is taken past `all` up to this length.
    first: usize,
}

/// The least room: enough while the largest body, compressed and expanded, is
/// no longer than `first`, up to a gas limit of 40M.
const LEAST_ROOM: Room = Room { all: 192 << 20, peer: 128 << 20, first: 8 << 20 };

impl Room {
    /// On a chain whose largest body has `largest` bytes. A peer may have two
    /// gossiped ones here, and two peers with all they may have leave room for
    /// one more.
    const fn of(largest: usize) -> Self {
        let first = 2 * largest;
        if first <= LEAST_ROOM.first {
            return LEAST_ROOM;
        }
        let peer = if 2 * first > LEAST_ROOM.peer { 2 * first } else { LEAST_ROOM.peer };
        Self { all: 2 * peer + first, peer, first }
    }
}

/// Bytes of the answers by hash, judged or waiting, past which only the first
/// one of a hash is taken.
const ANSWER_BYTES: usize = 128 << 20;
/// Bytes of the answers by hash past which none is.
const FIRST_ANSWER_BYTES: usize = 192 << 20;
/// How far under the highest commit's view a gossiped header's may be. A block
/// proposed again keeps the view it was first proposed in. The same on every
/// chain, whatever its leader tenure: it says how late a copy is still passed
/// on, which goes by the views that end meanwhile and not by who led them, and
/// a block under it comes by push, by hash or by range.
pub const VIEWS_BELOW_COMMIT: u64 = 16;
/// How far past this node's view a gossiped header's may be: as far as the
/// engine keeps messages for later.
pub const VIEWS_AHEAD: u64 = n42_h2_consensus::FUTURE_VIEW_WINDOW;
/// Blocks of one header view the topic passes on: both of a double proposal.
const PASSED_PER_VIEW: usize = 2;
/// Views whose passed on blocks are remembered. The window has 67 while every
/// view commits, and one more for each view without a commit.
const VIEWS_REMEMBERED: usize = 1024;
/// What is read of a body to find its header; a longer header is judged with
/// the rest.
const HEADER_PREFIX: usize = 8 << 10;
/// Seals whose verdict is remembered.
const SEALS_REMEMBERED: usize = 1024;
/// Good bodies remembered: another copy is compared, not hashed.
const REMEMBERED: usize = 4;
/// Bytes of the good bodies remembered; the last one always is.
const REMEMBERED_BYTES: usize = 64 << 20;

/// How a body came.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyRoad {
    /// By the block topic; it was passed on if it was good.
    Topic {
        /// The peer that delivered it.
        peer: PeerId,
        /// The author, when the message names one.
        from: Option<PeerId>,
    },
    /// Pushed by a peer.
    Push {
        /// The peer.
        peer: PeerId,
    },
    /// The answer to a request by hash.
    Fetched {
        /// Who answered.
        peer: PeerId,
        /// What was asked for.
        hash: B256,
    },
}

impl BodyRoad {
    /// The peer that delivered the body.
    pub const fn peer(&self) -> PeerId {
        match self {
            Self::Topic { peer, .. } | Self::Push { peer } | Self::Fetched { peer, .. } => *peer,
        }
    }

    /// The peer the body is known to come from: a peer of the topic only
    /// passes it on.
    pub const fn sender(&self) -> Option<PeerId> {
        match self {
            Self::Topic { from, .. } => *from,
            Self::Push { peer } | Self::Fetched { peer, .. } => Some(*peer),
        }
    }
}

/// A body that is the one its genuine header names.
#[derive(Debug)]
pub struct CheckedBody {
    /// The body, decoded; its transactions are slices of `rlp`.
    pub block: RawGossipBlock,
    /// The bytes it was decoded from.
    pub rlp: Bytes,
}

/// What [`judge_body`] found.
#[derive(Debug)]
pub enum BodyVerdict {
    /// The header is its proposer's and the body is the header's.
    Good(Box<CheckedBody>),
    /// Wrong whoever looks at it.
    Refused {
        /// The block, when its header is genuine and only the body is wrong.
        block_hash: Option<B256>,
        /// What is wrong.
        reason: String,
    },
    /// Not to be judged here; the bytes come back.
    Unjudged(&'static str, Bytes),
    /// Good, but ahead of this node's clock (B4): not taken yet.
    TooEarly(B256),
}

/// The views a gossiped header may be of.
#[derive(Debug, Clone, Default)]
pub struct ViewWindow {
    /// The highest commit's view; zero before the first commit.
    pub commit: CommitViewHint,
    /// The view this node is in. Raised after `commit`: once it is known, both
    /// ends are.
    pub current: CommitViewHint,
}

/// Where a view is, seen from the window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ViewPlace {
    /// Not to be said: the consensus loop has not given the ends yet.
    Unknown,
    /// Under it.
    Below,
    /// In it.
    Inside,
    /// Past it.
    Ahead,
}

impl ViewWindow {
    /// Where `view` is. Before the first commit nothing is under the window.
    pub fn place(&self, view: u64) -> ViewPlace {
        let current = self.current.get();
        let commit = self.commit.get();
        if current == 0 {
            ViewPlace::Unknown
        } else if view.saturating_add(VIEWS_BELOW_COMMIT) < commit {
            ViewPlace::Below
        } else if view > current.saturating_add(VIEWS_AHEAD) {
            ViewPlace::Ahead
        } else {
            ViewPlace::Inside
        }
    }
}

/// The verdict on one header's seal, made once: who asks meanwhile waits.
type SealVerdict = Arc<OnceLock<Result<(), String>>>;

/// The good bodies seen last, and the verdicts on the seals seen last.
#[derive(Debug, Default)]
pub struct KnownBodies {
    good: Mutex<VecDeque<(B256, Bytes)>>,
    seals: Mutex<(HashMap<B256, SealVerdict>, VecDeque<B256>)>,
}

impl KnownBodies {
    /// `check`'s verdict on the seal of the header `hash`, which covers it.
    fn seal(&self, hash: B256, check: impl FnOnce() -> Result<(), String>) -> Result<(), String> {
        let verdict = {
            let mut seals = self.seals.lock().unwrap_or_else(PoisonError::into_inner);
            let (verdicts, order) = &mut *seals;
            if !verdicts.contains_key(&hash) {
                if order.len() >= SEALS_REMEMBERED
                    && let Some(oldest) = order.pop_front()
                {
                    verdicts.remove(&oldest);
                }
                order.push_back(hash);
            }
            Arc::clone(verdicts.entry(hash).or_default())
        };
        verdict.get_or_init(check).clone()
    }

    fn get(&self, hash: &B256) -> Option<Bytes> {
        let kept = self.good.lock().unwrap_or_else(PoisonError::into_inner);
        kept.iter().find(|(known, _)| known == hash).map(|(_, rlp)| rlp.clone())
    }

    fn note(&self, hash: B256, rlp: &Bytes) {
        let mut kept = self.good.lock().unwrap_or_else(PoisonError::into_inner);
        if kept.iter().any(|(known, _)| *known == hash) {
            return;
        }
        while kept.len() >= REMEMBERED
            || (!kept.is_empty() && kept.iter().map(|(_, rlp)| rlp.len()).sum::<usize>() + rlp.len() > REMEMBERED_BYTES)
        {
            kept.pop_front();
        }
        kept.push_back((hash, rlp.clone()));
    }
}

/// What a header shows without its seal being checked: its view, and that
/// view's proposer when the chain's schedule is known.
fn cheap_check<'a>(header: &N42Header, rules: &'a HeaderRules) -> Result<(u64, Option<&'a ValidatorInfo>), String> {
    if header.number == 0 {
        return Err("a block of number 0: genesis is never sent".to_owned());
    }
    let extra = n42_h2_consensus::validate_profile1_header(header, rules).map_err(|err| err.to_string())?;
    let proposer = rules.proposers.as_ref().and_then(|schedule| schedule.proposer(extra.view));
    if proposer.is_some_and(|proposer| proposer.address != header.beneficiary) {
        return Err("B3: the coinbase is not the proposer of the header's view".to_owned());
    }
    Ok((extra.view, proposer))
}

/// The header of a body from the body's first bytes, with its hash; `None`
/// when they do not show it.
fn peek_header(data: &[u8], compressed: bool) -> Option<(B256, N42Header)> {
    let expanded;
    let start = if compressed {
        expanded = snappy_prefix(data, HEADER_PREFIX)?;
        &expanded[..]
    } else {
        &data[..data.len().min(HEADER_PREFIX)]
    };
    // The outer list's own length runs past what is here.
    let items = match *start.first()? {
        long @ 0xf8.. => start.get(1 + usize::from(long - 0xf7)..)?,
        0xc0..=0xf7 => &start[1..],
        _ => return None,
    };
    let mut rest = items;
    let head = alloy_rlp::Header::decode(&mut rest).ok().filter(|head| head.list)?;
    let mut item = items.get(..items.len() - rest.len() + head.payload_length)?;
    let hash = keccak256(item);
    let header = N42Header::decode(&mut item).ok()?;
    item.is_empty().then_some((hash, header))
}

/// The first `want` bytes, or a little more, of what raw snappy `data`
/// expands to; all of it when that is less. `None` when it is malformed.
fn snappy_prefix(data: &[u8], want: usize) -> Option<Vec<u8>> {
    // The expanded length, a varint, is not needed.
    let mut at = data.iter().take(5).position(|byte| *byte < 0x80)? + 1;
    let little = |at: usize, len: usize| {
        Some(data.get(at..at + len)?.iter().rev().fold(0usize, |value, byte| (value << 8) | usize::from(*byte)))
    };
    let mut out = Vec::with_capacity(want.min(HEADER_PREFIX) + 64);
    while out.len() < want && at < data.len() {
        let tag = usize::from(data[at]);
        at += 1;
        let (offset, len) = match tag & 3 {
            0 => {
                let mut len = tag >> 2;
                if len >= 60 {
                    let bytes = len - 59;
                    len = little(at, bytes)?;
                    at += bytes;
                }
                let literal = data.get(at..)?;
                let len = len + 1;
                out.extend_from_slice(literal.get(..len.min(want - out.len()))?);
                at += len;
                continue;
            }
            1 => (((tag >> 5) << 8) | little(at, 1)?, ((tag >> 2) & 7) + 4),
            2 => (little(at, 2)?, (tag >> 2) + 1),
            _ => (little(at, 4)?, (tag >> 2) + 1),
        };
        at += [0, 1, 2, 4][tag & 3];
        let from = out.len().checked_sub(offset).filter(|_| offset > 0)?;
        for back in from..from + len {
            out.push(out[back]);
        }
    }
    Some(out)
}

/// Judges one body under a profile-1 chain's `rules`; `asked` is the block
/// it was asked for as, if it was.
pub fn judge_body(
    rlp: Bytes,
    asked: Option<B256>,
    profile: HeaderProfile,
    rules: &HeaderRules,
    good: &KnownBodies,
) -> BodyVerdict {
    let refused = |block_hash, reason: String| BodyVerdict::Refused { block_hash, reason };
    if let Err(err) = rules.check_block_bytes(rlp.len()) {
        return refused(None, err.to_string());
    }
    let (hash, header) = match n42_h2_consensus::decode_block_body_header(&rlp, profile) {
        Ok(read) => read,
        Err(err) => return refused(None, err.to_string()),
    };
    if asked.is_some_and(|asked| asked != hash) {
        return refused(None, format!("another block, {hash}"));
    }
    let known = good.get(&hash);
    if known.is_none() {
        let proposer = match cheap_check(&header, rules) {
            Ok((_, Some(proposer))) => proposer,
            Ok((_, None)) => return BodyVerdict::Unjudged("no proposer known for the header's view", rlp),
            Err(reason) => return refused(None, reason),
        };
        let seal = || n42_h2_consensus::verify_profile1_seal(&header, proposer).map_err(|err| err.to_string());
        if let Err(reason) = good.seal(hash, seal) {
            return refused(None, reason);
        }
    }
    // A block has one body: a copy of one found good is compared with it.
    if known.as_ref().is_some_and(|known| *known != rlp) {
        return refused(Some(hash), "not the body of its header".to_owned());
    }
    // Reads the lists within the bounds and checks the rewards.
    let limits = rules.body_limits();
    let block = match n42_h2_consensus::decode_raw_block_body_within(&rlp, Some(&rlp), profile, true, limits) {
        Ok(block) => block,
        Err(err) => return refused(Some(hash), err.to_string()),
    };
    if known.is_none() {
        if alloy_consensus::proofs::ordered_trie_root_encoded(&block.transactions) != header.transactions_root {
            return refused(Some(hash), "block transactions root mismatch".to_owned());
        }
        good.note(hash, &rlp);
    }
    BodyVerdict::Good(Box::new(CheckedBody { block, rlp }))
}

/// Where a body waiting for its verdict came from, and what is owed for it.
#[derive(Debug)]
pub(crate) enum Origin {
    /// The block topic: gossipsub waits for the verdict.
    Topic { from: Option<PeerId>, id: gossipsub::MessageId },
    /// A push, already acknowledged.
    Push { fork_digest: [u8; 4] },
    /// An answer to a request by hash.
    Fetched { hash: B256, fork_digest: [u8; 4] },
}

impl Origin {
    const fn kind(&self) -> Kind {
        match self {
            Self::Topic { .. } => Kind::Topic,
            Self::Push { .. } => Kind::Push,
            Self::Fetched { .. } => Kind::Answer,
        }
    }
}

/// The roads, each with bounds of its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Topic,
    Push,
    Answer,
}

/// One judged body.
#[derive(Debug)]
pub(crate) struct Judged {
    /// The peer that delivered it.
    pub(crate) peer: PeerId,
    pub(crate) origin: Origin,
    pub(crate) verdict: BodyVerdict,
    pub(crate) bytes: usize,
}

/// Why a body was not taken to be judged.
#[derive(Debug)]
pub(crate) enum NotTaken {
    /// Its start shows it wrong: the verdict.
    Wrong(Box<Judged>),
    /// It gives way, which marks nobody.
    LetGo {
        origin: Box<Origin>,
        why: &'static str,
        /// The block to ask for once it is named. Unproven.
        block_hash: Option<B256>,
    },
}

/// The bodies taken to be judged whose verdict is not handed up yet, in the
/// order they came. Shared with the caller's side of the transport.
#[derive(Debug, Clone, Default)]
pub(crate) struct UnderWay(Arc<Mutex<Taken>>);

#[derive(Debug, Default)]
struct Taken {
    /// The place of the next one.
    next: u64,
    places: BTreeSet<u64>,
}

impl UnderWay {
    fn taken(&self) -> std::sync::MutexGuard<'_, Taken> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Gives the next body its place until the guard is dropped.
    pub(crate) fn enter(&self) -> Place {
        let mut taken = self.taken();
        let place = taken.next;
        taken.next += 1;
        taken.places.insert(place);
        Place { of: self.clone(), place }
    }

    /// Behind every body taken so far.
    pub(crate) fn mark(&self) -> u64 {
        self.taken().next
    }

    /// Whether a body before `mark` is under way.
    pub(crate) fn before(&self, mark: u64) -> bool {
        self.taken().places.first().is_some_and(|place| *place < mark)
    }
}

/// The place of one body in [`UnderWay`].
#[derive(Debug)]
pub(crate) struct Place {
    of: UnderWay,
    place: u64,
}

impl Drop for Place {
    fn drop(&mut self) {
        self.of.taken().places.remove(&self.place);
    }
}

struct Job {
    peer: PeerId,
    origin: Origin,
    /// As delivered: compressed when it came by the topic.
    data: Bytes,
    /// What it counts for.
    bytes: usize,
    place: Place,
}

/// The bodies of one peer.
#[derive(Debug, Default)]
struct Load {
    topic: usize,
    pushes: usize,
    answers: usize,
    /// Bytes of those nobody asked for.
    bytes: usize,
    running: usize,
    /// When its last body was started, in starts.
    turn: u64,
}

impl Load {
    const fn held(&self) -> usize {
        self.topic + self.pushes + self.answers
    }

    const fn of(&mut self, kind: Kind) -> &mut usize {
        match kind {
            Kind::Topic => &mut self.topic,
            Kind::Push => &mut self.pushes,
            Kind::Answer => &mut self.answers,
        }
    }
}

/// The blocks of one header view that were passed on.
#[derive(Debug, Default)]
struct PassedOfView {
    hashes: Vec<B256>,
    /// Whether it was said that there are more.
    told: bool,
}

/// The blocks passed on, by header view. The lowest view is forgotten first,
/// and none that is forgotten is passed on again.
#[derive(Debug, Default)]
struct Passed {
    views: BTreeMap<u64, PassedOfView>,
    /// The views under it may have been forgotten.
    floor: u64,
}

impl Passed {
    fn look(&self, hash: &B256, view: u64) -> PassOn {
        if view < self.floor {
            return PassOn::Forgotten;
        }
        match self.views.get(&view) {
            Some(passed) if passed.hashes.contains(hash) => PassOn::Again,
            Some(passed) if passed.hashes.len() >= PASSED_PER_VIEW => PassOn::Further,
            _ => PassOn::Yes,
        }
    }

    fn note(&mut self, hash: B256, view: u64) {
        self.views.entry(view).or_default().hashes.push(hash);
        while self.views.len() > VIEWS_REMEMBERED {
            let Some((lowest, _)) = self.views.pop_first() else { break };
            self.floor = lowest.saturating_add(1);
        }
    }
}

/// What becomes of a good body of the topic. One that does not go on is handed
/// up all the same, unless the block was passed on before.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PassOn {
    /// It goes on.
    Yes,
    /// The window is not known yet.
    Unknown,
    /// Its view is under the window.
    Below,
    /// Its view is past the window.
    Ahead,
    /// Which blocks of its view went on is not known any more.
    Forgotten,
    /// Others of its view went on, as many as do.
    Further,
    /// The block itself was passed on before.
    Again,
}

/// What comes back of a judged body, with its place among those under way.
type Verdict = (Judged, Place);

/// The bodies waiting for a verdict; see the module docs.
pub(crate) struct BodyChecks {
    rules: Arc<HeaderRules>,
    room: Room,
    profile: HeaderProfile,
    known: Arc<KnownBodies>,
    waiting: VecDeque<Job>,
    load: HashMap<PeerId, Load>,
    running: usize,
    /// Bytes of those nobody asked for.
    bytes: usize,
    /// Bytes of the answers by hash.
    answer_bytes: usize,
    /// The answers here by hash.
    answers: HashMap<B256, usize>,
    window: ViewWindow,
    passed: Passed,
    started: u64,
    under_way: UnderWay,
    back: (mpsc::UnboundedSender<Verdict>, mpsc::UnboundedReceiver<Verdict>),
}

impl BodyChecks {
    pub(crate) fn new(rules: Arc<HeaderRules>, profile: HeaderProfile) -> Self {
        let room = Room::of(crate::config::largest_body(rules.gas_limit, rules.max_block_bytes));
        Self {
            rules,
            room,
            profile,
            known: Arc::default(),
            waiting: VecDeque::new(),
            load: HashMap::new(),
            running: 0,
            bytes: 0,
            answer_bytes: 0,
            answers: HashMap::new(),
            window: ViewWindow::default(),
            passed: Passed::default(),
            started: 0,
            under_way: UnderWay::default(),
            back: mpsc::unbounded_channel(),
        }
    }

    /// The bodies here, for the caller's side of the transport.
    pub(crate) fn under_way(&self) -> UnderWay {
        self.under_way.clone()
    }

    /// Bounds the views of the topic by `window`.
    pub(crate) fn with_window(mut self, window: ViewWindow) -> Self {
        self.window = window;
        self
    }

    /// Whether the good body of `hash`, whose header is of `view`, goes on.
    pub(crate) fn pass_on(&self, hash: &B256, view: u64) -> PassOn {
        match self.window.place(view) {
            ViewPlace::Unknown => PassOn::Unknown,
            ViewPlace::Below => PassOn::Below,
            ViewPlace::Ahead => PassOn::Ahead,
            ViewPlace::Inside => self.passed.look(hash, view),
        }
    }

    /// Notes that the body of `hash`, judged good, went on.
    pub(crate) fn passed_on(&mut self, hash: B256, view: u64) {
        // The lower end only rises: what is under it is not asked for again.
        while let Some((lowest, _)) = self.passed.views.first_key_value()
            && self.window.place(*lowest) == ViewPlace::Below
        {
            self.passed.views.pop_first();
        }
        self.passed.note(hash, view);
    }

    /// Says, once a view, that its `leader` sealed more blocks than go on.
    pub(crate) fn tell_further(&mut self, view: u64, leader: Address) {
        if let Some(passed) = self.passed.views.get_mut(&view)
            && !std::mem::replace(&mut passed.told, true)
        {
            tracing::warn!(
                target: "n42.h2.net",
                view,
                %leader,
                passed_on = ?passed.hashes,
                "the leader sealed several blocks of one view; the topic passes no further one on"
            );
        }
    }

    /// Takes a body to be judged, unless its start shows it wrong, the topic
    /// does not pass it on, or there is no room for it. Never waits.
    pub(crate) fn take(&mut self, peer: PeerId, origin: Origin, data: Bytes) -> Result<(), NotTaken> {
        let kind = origin.kind();
        let wrong = |origin, reason| {
            let verdict = BodyVerdict::Refused { block_hash: None, reason };
            NotTaken::Wrong(Box::new(Judged { peer, origin, verdict, bytes: 0 }))
        };
        let mut bytes = data.len();
        if kind == Kind::Topic {
            match expanded_len(&data, &self.rules) {
                Ok(len) => bytes += len,
                Err(reason) => return Err(wrong(origin, reason)),
            }
        }
        let mut block_hash = None;
        if kind != Kind::Answer
            && let Some((hash, header)) = peek_header(&data, kind == Kind::Topic)
        {
            let view = match cheap_check(&header, &self.rules) {
                Ok((view, _)) => view,
                Err(reason) => return Err(wrong(origin, reason)),
            };
            if kind == Kind::Topic {
                // With the hash left, the block is asked for once a message
                // names it: this node may be the one behind.
                let outside = match self.pass_on(&hash, view) {
                    PassOn::Yes => None,
                    PassOn::Unknown => Some(("this node's view is not known yet", Some(hash))),
                    PassOn::Below => Some(("a view long committed", None)),
                    PassOn::Ahead => Some(("a view far ahead", Some(hash))),
                    PassOn::Forgotten => Some(("a view of long ago", Some(hash))),
                    PassOn::Further => {
                        self.tell_further(view, header.beneficiary);
                        Some(("others of its view were passed on", Some(hash)))
                    }
                    PassOn::Again => Some(("passed on before", None)),
                };
                if let Some((why, block_hash)) = outside {
                    return Err(NotTaken::LetGo { origin: Box::new(origin), why, block_hash });
                }
            }
            block_hash = Some(hash);
        }
        let load = self.load.entry(peer).or_default();
        if let Origin::Fetched { hash, .. } = &origin {
            let hash = *hash;
            let others = self.answers.get(&hash).copied().unwrap_or(0);
            let again = |job: &Job| {
                job.peer == peer && matches!(&job.origin, Origin::Fetched { hash: asked, .. } if *asked == hash)
            };
            let twice = others > 0 && self.waiting.iter().any(again);
            let most = if others > 0 { ANSWER_BYTES } else { FIRST_ANSWER_BYTES };
            if twice || (self.answer_bytes > 0 && self.answer_bytes + bytes > most) {
                if load.held() == 0 {
                    self.load.remove(&peer);
                }
                // With another answer here the asking goes on by itself.
                let block_hash = (others == 0).then_some(hash);
                return Err(NotTaken::LetGo { origin: Box::new(origin), why: "no room for another answer", block_hash });
            }
            *self.answers.entry(hash).or_default() += 1;
            self.answer_bytes += bytes;
        } else {
            let most = if kind == Kind::Push { PUSHES_PER_PEER } else { GOSSIPED_PER_PEER };
            let first = load.topic + load.pushes == 0;
            let fits = *load.of(kind) < most
                && (first || load.bytes + bytes <= self.room.peer)
                && ((first && bytes <= self.room.first) || self.bytes + bytes <= self.room.all);
            if !fits {
                if load.held() == 0 {
                    self.load.remove(&peer);
                }
                return Err(NotTaken::LetGo { origin: Box::new(origin), why: "no room for another body", block_hash });
            }
            load.bytes += bytes;
            self.bytes += bytes;
        }
        *load.of(kind) += 1;
        let job = Job { peer, origin, data, bytes, place: self.under_way.enter() };
        if kind == Kind::Answer {
            self.waiting.push_front(job);
        } else {
            self.waiting.push_back(job);
        }
        self.start();
        Ok(())
    }

    /// Drops the answers for `hash` that wait for their check.
    pub(crate) fn forget_answers(&mut self, hash: &B256) {
        let for_it = |job: &Job| matches!(&job.origin, Origin::Fetched { hash: asked, .. } if asked == hash);
        while let Some(at) = self.waiting.iter().position(for_it) {
            if let Some(job) = self.waiting.remove(at) {
                self.left(&job.peer, &job.origin, job.bytes);
            }
        }
    }

    /// Gives back what a body from `peer` held.
    fn left(&mut self, peer: &PeerId, origin: &Origin, bytes: usize) {
        let kind = origin.kind();
        if let Origin::Fetched { hash, .. } = origin {
            self.answer_bytes = self.answer_bytes.saturating_sub(bytes);
            if let Some(count) = self.answers.get_mut(hash) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    self.answers.remove(hash);
                }
            }
        } else {
            self.bytes = self.bytes.saturating_sub(bytes);
        }
        if let Some(load) = self.load.get_mut(peer) {
            if kind != Kind::Answer {
                load.bytes = load.bytes.saturating_sub(bytes);
            }
            let of_kind = load.of(kind);
            *of_kind = of_kind.saturating_sub(1);
            if load.held() == 0 {
                self.load.remove(peer);
            }
        }
    }

    /// The next verdict. Cancel safe.
    pub(crate) async fn next(&mut self) -> Judged {
        let Some((judged, _place)) = self.back.1.recv().await else {
            // Never: `self` holds a sender.
            return std::future::pending().await;
        };
        self.running = self.running.saturating_sub(1);
        if let Some(load) = self.load.get_mut(&judged.peer) {
            load.running = load.running.saturating_sub(1);
        }
        self.left(&judged.peer, &judged.origin, judged.bytes);
        self.start();
        judged
    }

    /// Starts what waits within the bounds: the peers in turn, each one's
    /// oldest first.
    fn start(&mut self) {
        while self.running < RUNNING_MAX {
            let next = self
                .load
                .iter()
                .filter(|(_, load)| load.held() > load.running && load.running < RUNNING_PER_PEER)
                .min_by_key(|(_, load)| (load.running, load.turn))
                .map(|(peer, _)| *peer);
            let Some(at) = next.and_then(|peer| self.waiting.iter().position(|job| job.peer == peer)) else {
                return;
            };
            let Some(job) = self.waiting.remove(at) else { return };
            self.running += 1;
            self.started += 1;
            let load = self.load.entry(job.peer).or_default();
            load.running += 1;
            load.turn = self.started;
            let (rules, profile, known, back) =
                (Arc::clone(&self.rules), self.profile, Arc::clone(&self.known), self.back.0.clone());
            tokio::task::spawn_blocking(move || {
                let Job { peer, origin, data, bytes, place } = job;
                // A panic must not keep the peer's share for ever.
                let verdict = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    judge_delivered(&origin, data, profile, &rules, &known)
                }))
                .unwrap_or_else(|_| BodyVerdict::Unjudged("the check did not finish", Bytes::new()));
                // The receiver is gone when the transport is: nothing is owed.
                let _ = back.send((Judged { peer, origin, verdict, bytes }, place));
            });
        }
    }
}

impl std::fmt::Debug for BodyChecks {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BodyChecks")
            .field("waiting", &self.waiting.len())
            .field("running", &self.running)
            .finish_non_exhaustive()
    }
}

/// [`judge_body`] on the bytes as delivered.
fn judge_delivered(
    origin: &Origin,
    data: Bytes,
    profile: HeaderProfile,
    rules: &HeaderRules,
    good: &KnownBodies,
) -> BodyVerdict {
    match origin {
        Origin::Topic { .. } => {
            let now_secs = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |since| since.as_secs());
            match judge_gossiped(&data, profile, rules, good, now_secs) {
                // Handed up as it came.
                BodyVerdict::Unjudged(why, _) => BodyVerdict::Unjudged(why, data),
                verdict => verdict,
            }
        }
        Origin::Push { .. } => judge_body(data, None, profile, rules, good),
        Origin::Fetched { hash, .. } => judge_body(data, Some(*hash), profile, rules, good),
    }
}

/// What raw snappy `data` says it expands to, within the chain's block size.
fn expanded_len(data: &[u8], rules: &HeaderRules) -> Result<usize, String> {
    let len = snap::raw::decompress_len(data).map_err(|err| format!("block: {err}"))?;
    rules.check_block_bytes(len).map_err(|err| format!("block: {err}"))?;
    Ok(len)
}

/// [`judge_body`] on a message of the block topic (raw snappy), and B4 on the
/// live road: a header stamped past `now + 2 s` is not judged.
pub(crate) fn judge_gossiped(
    data: &[u8],
    profile: HeaderProfile,
    rules: &HeaderRules,
    good: &KnownBodies,
    now_secs: u64,
) -> BodyVerdict {
    // Before the room for it is made.
    let rlp = expanded_len(data, rules)
        .and_then(|_| crate::block_gossip::decompress_block_gossip(data).map_err(|err| format!("block: {err}")));
    let rlp = match rlp {
        Ok(rlp) => Bytes::from(rlp),
        Err(reason) => return BodyVerdict::Refused { block_hash: None, reason },
    };
    match judge_body(rlp, None, profile, rules, good) {
        BodyVerdict::Good(body)
            if n42_h2_consensus::check_profile1_vote_time(body.block.header.timestamp, now_secs).is_err() =>
        {
            BodyVerdict::TooEarly(body.block.block_hash)
        }
        verdict => verdict,
    }
}

#[cfg(test)]
#[path = "body_check_tests.rs"]
pub(crate) mod tests;
