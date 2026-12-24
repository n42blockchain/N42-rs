// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The committed-head vote rule (Profile 1): every block-endorsing signature
//! -- the Round-1 vote, the commit vote (the leader's own too), the proposal
//! and the leader's self-vote -- must extend this node's committed head C.
//! The verdict is allow, refuse or wait; a wait never passes.
//!
//! C comes only from commits verified on the commit domain: this engine's
//! own commit (a CommitQC it formed or a Decide it verified) and the
//! sources the service verified and handed over
//! ([`super::ConsensusEngine::note_verified_commit`]). Heights come only
//! from header links whose hash the service checked
//! ([`super::ConsensusEngine::note_header_link`]).
//!
//! Two verified commits on one chain are normal (C is the higher). Two
//! verified commits where neither is an ancestor of the other are a
//! conflict: reported to the service, which enters the safety halt. A
//! relation that cannot be decided (a link missing, the walk bound) is a
//! wait: votes wait and the relation is checked again when a link or a
//! commit arrives. It never halts and never allows.
//!
//! The highest verified commit counts. A commit makes no vote wait when it is
//! at or below the last one placed with its own certificate (genesis before
//! the first), or when the links from the block voted for meet it. Any other
//! one holds the vote, whatever certificate that block has: its header and
//! those on the way down are asked for, and whichever come first decide that
//! it is on that chain or on another ([`CommittedHeadRule::holds_votes`]). One
//! whose certificate does not verify never gets here. A verified commit whose own header is
//! missing raises the lock and is fetched, and becomes C when its height is
//! known. A block that is only proposed proves nothing: it gets no vote.
//!
//! One rule says when two certificates contradict each other
//! ([`CommittedHeadRule::fork`]), whatever brings them and in every order: a
//! block with a verified certificate of a later view than a commit has to stand
//! on that commit.
//!
//! C decides about votes and may move up to a commit before the headers have
//! joined it to the one before. What a node carries out goes by the *placed*
//! commit ([`CommittedHeadRule::placed`]): the highest one shown to stand on
//! every commit placed before it. The marker names it, and the execution
//! layer follows no commit that is not on its chain. A commit shown to stand
//! there is placed also while another one's header is missing: that one is
//! kept and looked for, and compared with the placed commit as soon as headers
//! show where it stands: its own, or those of a later commit, which hold it or
//! show another chain ([`CommittedHeadRule::fork`]). A start knows it again from the checkpoint or the
//! lock when it was the highest.
//!
//! A start that finds no commit waits, and any verified commit QC, old or
//! new, ends that wait once it agrees with the lock
//! ([`CommittedHeadRule::admits`]).
//!
//! The rule is a further AND before the vote-log write and the signature;
//! signing bytes, the wire and QC formation are unchanged. Timeouts,
//! NewView and view reports are not gated.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

use alloy_primitives::{
    B256,
    map::{B256Map, B256Set},
};
use n42_h2_primitives::consensus::{PrepareQC, QuorumCertificate, ViewNumber};

/// Steps a vote's ancestry walk takes at most; beyond it the vote waits.
pub const VOTE_WALK_BOUND: u64 = 1280;

/// Header links kept (hash -> height, parent). Also the bound of the walk
/// that relates two verified commits.
pub const MAX_LINKS: usize = 16_384;

/// Verified commits whose place against C is not decided yet; past this the
/// lowest is set aside (the newest decide the head).
pub const MAX_PENDING: usize = 16;

/// Verified commits set aside at most: past it one that is neither the lowest
/// nor the highest is lost, with a log line.
pub const MAX_ASIDE: usize = 1_024;

/// Of those set aside, the ones certified before the placed commit: no vote
/// waits for them, so fewer are kept and looked for. Again the lowest and the
/// highest stay; C and the placed commit are not among them.
pub const MAX_OLD_ASIDE: usize = 32;

/// This node's committed head.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommittedHead {
    /// No verified source and the store is not empty: every endorsement
    /// waits until a verified commit sets C.
    Unavailable,
    /// No commit yet: the genesis block is the commit, at height
    /// 0. A block whose chain leads down to it is judged like a descendant of
    /// any other commit.
    Genesis,
    /// The highest verified commit.
    Known {
        /// The block.
        hash: B256,
        /// Its height, from a hash-checked header link.
        height: u64,
    },
}

/// A block and the commits that hold its vote back, each with its height when
/// known.
pub type HeldBack = (B256, Vec<(B256, Option<u64>)>);

/// The rule's answer for one block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChVerdict {
    /// The block is C, extends C, or is C's ancestor.
    Allow,
    /// The block provably does not extend C.
    Refuse(&'static str),
    /// Not decidable now (missing link, walk bound, no C yet, a verified
    /// commit not placed yet, the marker write failed).
    Wait(&'static str),
}

/// Two verified commits on different chains.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChConflict {
    /// The committed head's block, or the one certified first, and its height.
    pub head: (B256, Option<u64>),
    /// The QC behind the committed head, when known.
    pub head_qc: Option<QuorumCertificate>,
    /// One of the two and the view of an earlier commit of it, where that is
    /// part of the proof.
    pub first_view: Option<(B256, ViewNumber)>,
    /// The other verified commit's block and its height, when known.
    pub other: (B256, Option<u64>),
    /// Its QC.
    pub other_qc: QuorumCertificate,
}

/// A signature the rule holds back, re-checked on every event, header link
/// and commit; dropped on a view change (one slot).
#[derive(Debug, Clone)]
pub(super) enum ChHold {
    Round1 { view: ViewNumber, block_hash: B256 },
    CommitVote(Box<PrepareQC>),
    LeaderCommitVote { view: ViewNumber, block_hash: B256 },
    OwnBlock { view: ViewNumber, block_hash: B256, tx_root_hash: Option<B256> },
}

impl ChHold {
    pub(super) const fn view(&self) -> ViewNumber {
        match self {
            Self::Round1 { view, .. } | Self::LeaderCommitVote { view, .. } | Self::OwnBlock { view, .. } => *view,
            Self::CommitVote(pqc) => pqc.view,
        }
    }
}

/// How block `a` relates to block `b`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Relation {
    /// `a` is `b` or a descendant of it.
    Extends,
    /// `a` is a strict ancestor of `b`.
    Ancestor,
    /// Neither: different chains.
    Conflict,
    /// A link is missing or the walk is too long.
    Undecided,
}

/// What is verified about one block. A certificate of its own and one that only
/// covers it are two things: the second is of a block above it, and says of this
/// one that it is committed, never that it was certified in that view.
#[derive(Debug, Clone, Copy, Default)]
struct Verified<'a> {
    /// Its own commit certificates of the lowest and of the highest view.
    commits: Option<(&'a QuorumCertificate, &'a QuorumCertificate)>,
    /// Its own certificate of the highest view, of either round.
    highest: Option<&'a QuorumCertificate>,
    /// The certificate of the lowest view that covers it (a pulled block's).
    covered: Option<&'a QuorumCertificate>,
}

impl<'a> Verified<'a> {
    fn add_own(&mut self, qc: &'a QuorumCertificate, commit: bool) {
        if self.highest.is_none_or(|held| qc.view > held.view) {
            self.highest = Some(qc);
        }
        if commit {
            let (low, high) = self.commits.unwrap_or((qc, qc));
            self.commits = Some((if qc.view < low.view { qc } else { low }, if qc.view > high.view { qc } else { high }));
        }
    }

    fn add_covered(&mut self, qc: &'a QuorumCertificate) {
        if self.covered.is_none_or(|held| qc.view < held.view) {
            self.covered = Some(qc);
        }
    }

    /// The certificate of the lowest view that commits it, its own or one that
    /// covers it: what is certified after that view stands on it.
    fn committed(&self) -> Option<&'a QuorumCertificate> {
        self.commits.map(|(low, _)| low).into_iter().chain(self.covered).min_by_key(|qc| qc.view)
    }

    /// The highest view that commits it.
    fn last_view(&self) -> ViewNumber {
        self.commits.map(|(_, high)| high).into_iter().chain(self.covered).map(|qc| qc.view).max().unwrap_or(0)
    }

    /// A view of its own commits between the two given.
    fn commit_between(&self, low: ViewNumber, high: ViewNumber) -> Option<&'a QuorumCertificate> {
        let (first, last) = self.commits?;
        [first, last].into_iter().find(|qc| low < qc.view && qc.view < high)
    }
}

/// Verified certificates kept by view, of either round, each under the block it
/// certifies itself. Past it the one of the lowest view goes first
/// ([`CommittedHeadRule::note_view`]).
const MAX_VIEWS: usize = 1_024;

const APART: &str = "the execution layer's chain does not hold a verified commit below the committed head: its headers decide";
const BARRED: &str = "the block stands on a lock that does not verify, shown on another chain than the first commit";
const UNMET_COMMIT: &str = "a verified commit's header is missing and the block's chain leads down to the committed head without it";
const PASSED_OVER: &str = "a verified commit above the last placed one is not shown on the block's chain yet: the headers decide";
const MISSING_COMMIT: &str = "a verified commit's header is missing and the block is not shown to extend it or the lock's block";

/// Locks compared at most with the first commit after a start at one time.
const MAX_WAYS: usize = crate::first_commit_file::MAX_LOCKS;

/// A first commit after a start: its block and height, its certificate, and
/// the locks compared with it, each with whether the execution layer's chain
/// joined it to the commit.
pub type ComparedCommit = ((B256, u64), QuorumCertificate, Vec<(QuorumCertificate, bool)>);

/// The way by checked links from a lock down to the first commit after a
/// start: opened where the links did not reach the commit when it became C.
#[derive(Debug)]
struct Way {
    /// The lock, and whether its signatures verify: one whose do not proves
    /// nothing.
    top: QuorumCertificate,
    verified: bool,
    /// The commit, its height and its certificate.
    low: (B256, u64),
    low_qc: QuorumCertificate,
    /// The next block on the way, its header not here yet.
    at: B256,
    /// More blocks than half of [`MAX_LINKS`]: the headers are followed
    /// without being kept, or they would push out those votes need.
    long: bool,
    /// The execution layer's chain leads from the lock to the commit: votes
    /// go by the lock meanwhile.
    joined: bool,
    /// Its commit ended the wait of a start (else it is the head a start
    /// found, which its files hold).
    first: bool,
    /// The links have led to the commit.
    done: bool,
}

/// A verified commit on which everything of its view and below is settled: every
/// commit kept of those views stands on its chain by whole links, and those
/// certificates were compared with each other. What comes later is compared with
/// it and with what is later still ([`CommittedHeadRule::compared_from`]).
#[derive(Debug)]
struct Base {
    hash: B256,
    /// The view of its commit certificate.
    view: ViewNumber,
    /// Where ways of that comparison ended: one of these headers opens it again.
    stops: B256Set,
}

/// How far below [`Base`] a commit is looked for on its chain.
const BASE_WALK: usize = 64;
/// More ends of ways than this are looked at again instead of kept.
const MAX_BASE_STOPS: usize = 64;

/// The rule's state (see the module documentation).
#[derive(Debug)]
pub(super) struct CommittedHeadRule {
    /// On: the service enabled it (Profile 1).
    pub(super) active: bool,
    /// The genesis block, the placed commit until one is placed; zero when not
    /// named.
    pub(super) genesis: B256,
    head: CommittedHead,
    head_qc: Option<QuorumCertificate>,
    /// The placed commit (module docs), its height and its certificate, which
    /// may name a block above it (a pulled block's).
    placed: Option<(B256, u64, QuorumCertificate)>,
    /// The last placed commit that was placed with its own certificate, and
    /// that one's view.
    certified: Option<(B256, ViewNumber)>,
    /// Blocks the execution layer's chain holds above a commit that waits, each
    /// with that commit: it is met there. That is no proof, and whole links
    /// without the commit are the conflict all the same.
    rows: Vec<(B256, B256)>,
    /// [`Self::certified`] had waited for its place, a later verified commit
    /// was known then, or a start found it: a block has to be shown to stand
    /// on it.
    show_base: bool,
    /// The blocks whose missing header ended a way in the last comparison
    /// ([`Self::judge`]).
    stops: B256Set,
    /// A certificate or a placed commit came since the last comparison.
    stale: bool,
    /// What the next comparison starts from; none: from every certificate kept.
    base: Option<Base>,
    /// Compares every certificate each time.
    #[cfg(test)]
    compare_all: bool,
    /// For each commit compared the first block without a header on the way
    /// down from it.
    ends: B256Map<B256>,
    /// How far down C's links lead: C and the lowest block reached.
    head_way: Option<(B256, B256)>,
    pending: VecDeque<(B256, QuorumCertificate)>,
    /// Set once the start found no commit: the lock (and whether it is
    /// verified) a commit has to agree with before it ends the wait
    /// ([`Self::admits`]).
    pub(super) wait_lock: Option<Box<(QuorumCertificate, bool)>>,
    /// Verified commits below C whose place under it is not proven: no vote
    /// waits for them, one found on another chain is the conflict. An entry
    /// goes only when headers or the execution layer's chain show it to be C
    /// or an ancestor of it, never by its view or height.
    aside: Vec<(B256, QuorumCertificate)>,
    /// Those of [`Self::aside`] the execution layer's chain does not hold at
    /// their height. That is no proof: votes wait and C's own links, read
    /// down to that height, decide.
    apart: Vec<B256>,
    /// The next block on that way down and its height, when it is begun.
    descent: Option<(B256, u64)>,
    /// The verified certificates by view, the newest [`MAX_VIEWS`] and those of
    /// the commits still compared, and whether each is a commit QC.
    by_view: BTreeMap<ViewNumber, (QuorumCertificate, bool)>,
    /// The last lock (block and view) that did not verify: it proves nothing.
    lock_refused: Option<(B256, ViewNumber)>,
    /// The locks still compared with the first commit after a start, the
    /// oldest first. A later lock is added with its own way, which ends where
    /// it meets an older one; a later commit changes nothing here. Those done
    /// stay while the commit is C: they join a block above them to it.
    ways: Vec<Way>,
    /// Locks that do not verify and that the headers showed on another chain
    /// than the first commit: nothing on them is signed for.
    barred: Vec<B256>,
    /// The lock last added to [`Self::ways`].
    way_lock: Option<(B256, ViewNumber)>,
    /// Links noted and commits placed so far: what a waiting commit's place
    /// depends on.
    changes: u64,
    links: B256Map<(u64, B256)>,
    link_fifo: VecDeque<B256>,
    /// The service could not write the marker of the last commit: every
    /// endorsement waits until a write succeeds (fail closed).
    pub(super) write_blocked: bool,
    conflict: Option<ChConflict>,
    pub(super) hold: Option<ChHold>,
}

impl Default for CommittedHeadRule {
    fn default() -> Self {
        Self {
            active: false,
            genesis: B256::ZERO,
            head: CommittedHead::Unavailable,
            head_qc: None,
            placed: None,
            certified: None,
            rows: Vec::new(),
            show_base: false,
            ends: B256Map::default(),
            stops: B256Set::default(),
            stale: true,
            base: None,
            #[cfg(test)]
            compare_all: false,
            head_way: None,
            pending: VecDeque::new(),
            wait_lock: None,
            aside: Vec::new(),
            apart: Vec::new(),
            descent: None,
            by_view: BTreeMap::new(),
            lock_refused: None,
            ways: Vec::new(),
            barred: Vec::new(),
            way_lock: None,
            changes: 0,
            links: B256Map::default(),
            link_fifo: VecDeque::new(),
            write_blocked: false,
            conflict: None,
            hold: None,
        }
    }
}

impl CommittedHeadRule {
    pub(super) const fn head(&self) -> CommittedHead {
        self.head
    }

    pub(super) const fn conflict(&self) -> Option<&ChConflict> {
        self.conflict.as_ref()
    }

    /// The CommitQC that placed C (none at genesis or unavailable).
    pub(super) const fn head_qc(&self) -> Option<&QuorumCertificate> {
        self.head_qc.as_ref()
    }

    /// The pending commits (not yet placed against C): the block and its
    /// height when its header link is known.
    pub(super) fn pending_commits(&self) -> Vec<(B256, Option<u64>)> {
        self.pending.iter().map(|(hash, _)| (*hash, self.links.get(hash).map(|(height, _)| *height))).collect()
    }

    /// The highest view of a verified commit still waiting for its place.
    pub(super) fn highest_pending_view(&self) -> Option<ViewNumber> {
        self.pending.iter().map(|(_, qc)| qc.view).max()
    }

    pub(super) fn pending_len(&self) -> usize {
        self.pending.len()
    }

    /// The start before any commit: C = genesis. Only from `Unavailable` with
    /// nothing pending (a verified source always wins).
    pub(super) fn set_genesis(&mut self) {
        if self.head == CommittedHead::Unavailable && self.pending.is_empty() {
            self.wait_lock = None;
            self.head = CommittedHead::Genesis;
        }
    }

    /// A header link whose hash the caller checked.
    pub(super) fn note_link(&mut self, hash: B256, height: u64, parent: B256) {
        self.note_links(&[(hash, height, parent)]);
    }

    /// Header links whose hashes the caller checked. They are compared once
    /// all of them are kept: the way down is walked once for a whole answer.
    /// Before a commit is placed the first of several depends on what came
    /// first, and they are taken one by one.
    pub(super) fn note_links(&mut self, links: &[(B256, u64, B256)]) {
        if self.placed.is_none() && links.len() > 1 {
            links.iter().for_each(|link| self.note_links(std::slice::from_ref(link)));
            return;
        }
        for &(hash, height, parent) in links {
            self.keep_link(hash, height, parent);
        }
        self.judge(None);
        // A commit that waited for one of them may stand on the placed one
        // whatever its place against C.
        for &(hash, ..) in links {
            let waiting = self.pending.iter().chain(&self.aside).find(|(commit, _)| *commit == hash).map(|(_, qc)| qc.clone());
            if let Some(qc) = waiting {
                self.place_shown(hash, &qc);
            }
        }
        self.resolve();
        self.follow_ways(None);
    }

    fn keep_link(&mut self, hash: B256, height: u64, parent: B256) {
        if self.links.insert(hash, (height, parent)).is_none() {
            self.changes += 1;
            if self.base.as_ref().is_some_and(|base| base.stops.contains(&hash) || self.certified_up_to(base.view, hash)) {
                self.base = None;
            }
            self.link_fifo.push_back(hash);
            while self.link_fifo.len() > MAX_LINKS {
                if let Some(old) = self.link_fifo.pop_front() {
                    self.links.remove(&old);
                }
            }
        }
        self.stale |= self.concerns(hash);
    }

    /// Whether a lock is compared over a long way, of which not every header is
    /// kept ([`Self::only_followed`]).
    pub(super) fn follows_a_long_way(&self) -> bool {
        self.ways.iter().any(|way| !way.done && way.long)
    }

    /// The placed commit (module docs).
    pub(super) const fn placed(&self) -> Option<&(B256, u64, QuorumCertificate)> {
        self.placed.as_ref()
    }

    /// Takes the commit an earlier run had placed, before any other is noted.
    pub(super) fn restore_placed(&mut self, hash: B256, height: u64, qc: QuorumCertificate) {
        if self.placed.is_none() && self.head == CommittedHead::Unavailable && self.pending.is_empty() {
            self.set_placed(hash, height, qc);
        }
    }

    fn set_placed(&mut self, hash: B256, height: u64, qc: QuorumCertificate) {
        self.changes += 1;
        if qc.block_hash == hash {
            let same = self.show_base && self.certified.is_some_and(|(base, _)| base == hash);
            let waits = || self.pending.iter().chain(&self.aside).map(|(_, qc)| qc);
            let later = |other: &QuorumCertificate| other.view > qc.view && other.block_hash != hash;
            self.show_base = same || waits().any(|other| other.block_hash == hash || later(other)) || self.head_qc.as_ref().is_some_and(later);
            // The lowest of its own certificates.
            let view = self.certified.filter(|(base, _)| *base == hash).map_or(qc.view, |(_, view)| view.min(qc.view));
            self.certified = Some((hash, view));
        }
        self.placed = Some((hash, height, qc));
        self.stale = true;
    }

    /// How `block` relates to the placed commit, by links.
    fn to_placed(&self, block: B256) -> Option<Relation> {
        let (placed, at, _) = self.placed.as_ref()?;
        if block == *placed {
            return Some(Relation::Extends);
        }
        let (height, _) = self.links.get(&block)?;
        Some(self.relation(block, *height, *placed, *at, MAX_LINKS as u64))
    }

    /// Whether `block` is the placed commit or shown to be below it.
    pub(super) fn placed_covers(&self, block: B256) -> bool {
        self.placed.as_ref().is_some_and(|(placed, ..)| *placed == block) || self.to_placed(block) == Some(Relation::Ancestor)
    }

    /// Whether links show `block` beside the placed commit's chain.
    pub(super) fn beside_placed(&self, block: B256) -> bool {
        self.to_placed(block) == Some(Relation::Conflict)
    }

    /// Whether `block` is the placed commit or on its chain, above or below,
    /// by links.
    pub(super) fn on_placed_chain(&self, block: B256) -> bool {
        let Some((placed, ..)) = &self.placed else {
            return false;
        };
        if block == *placed {
            return true;
        }
        match self.to_placed(block) {
            Some(Relation::Ancestor) => true,
            Some(Relation::Conflict) => false,
            // Nothing is added to the chain once two commits contradict.
            _ if self.conflict.is_some() => false,
            // Nor past a commit that waits.
            _ if self.own_view(block).is_some_and(|view| self.passes_over(block, view, None)) => false,
            Some(Relation::Extends) => true,
            _ => self.above_joined_lock(block, *placed),
        }
    }

    /// The view of `block`'s own commit certificate, while it is not placed.
    fn own_view(&self, block: B256) -> Option<ViewNumber> {
        let head = self.head_qc.as_ref().filter(|qc| qc.block_hash == block);
        let waits = || self.pending.iter().chain(&self.aside).map(|(_, qc)| qc).find(|qc| qc.block_hash == block);
        head.or_else(waits).map(|qc| qc.view)
    }

    /// See [`Self::changes`].
    pub(super) const fn changes(&self) -> u64 {
        self.changes
    }

    /// Whether `block` is, or descends by links from, a lock that the
    /// execution layer's chain or a way followed to its end joins to the
    /// commit `low`. The headers between the two go on being compared.
    fn above_joined_lock(&self, block: B256, low: B256) -> bool {
        self.ways.iter().filter(|way| way.low.0 == low && (way.joined || way.done)).any(|way| {
            let (top, block) = (way.top.block_hash, (block, self.links.get(&block)));
            top == block.0
                || matches!((block.1, self.links.get(&top)), (Some((height, _)), Some((top_height, _)))
                    if height > top_height && self.relation(block.0, *height, top, *top_height, MAX_LINKS as u64) == Relation::Extends)
        })
    }

    /// The verified commit `hash` becomes the placed one when links show it
    /// above that on its chain. On another chain it is the conflict.
    pub(super) fn place(&mut self, hash: B256, qc: &QuorumCertificate) {
        self.judge(Some((hash, qc)));
        if self.conflict.is_none() {
            self.place_shown(hash, qc);
        }
    }

    /// [`Self::place`] once the certificates are compared.
    fn place_shown(&mut self, hash: B256, qc: &QuorumCertificate) {
        let Some((placed, at, placed_qc)) = &self.placed else {
            return;
        };
        let (placed, at) = (*placed, *at);
        if placed == hash {
            // Its own certificate after its anchor's, and of its own the one of
            // the lowest view: that is the marker's.
            let own = qc.block_hash == hash && (placed_qc.block_hash != hash || qc.view < placed_qc.view);
            if own && !self.passes_over(hash, qc.view, None) {
                self.set_placed(hash, at, qc.clone());
            }
            return;
        }
        let Some((height, _)) = self.links.get(&hash).copied() else {
            return;
        };
        let shown = match self.relation(hash, height, placed, at, MAX_LINKS as u64) {
            Relation::Extends => qc.block_hash != hash || !self.passes_over(hash, qc.view, None),
            Relation::Undecided => height > at && self.above_joined_lock(hash, placed) && !self.passes_over(hash, qc.view, None),
            Relation::Ancestor | Relation::Conflict => false,
        };
        if shown {
            self.set_placed(hash, height, qc.clone());
        }
    }

    /// The lowest commit that waits for its place above the placed one and was
    /// certified before `view`.
    pub(super) fn waiting_before(&self, view: ViewNumber) -> Option<&QuorumCertificate> {
        let (_, base_view) = self.certified?;
        let waits = self.pending.iter().chain(&self.aside).filter(|(hash, qc)| qc.block_hash == *hash);
        waits.map(|(_, qc)| qc).filter(|qc| qc.view > base_view && qc.view < view).min_by_key(|qc| qc.view)
    }

    /// After a start: what is signed for has to be shown on the placed commit,
    /// whatever the lock or a later commit is.
    pub(super) fn show_placed(&mut self) {
        self.show_base = self.certified.is_some();
    }

    /// The view the placed commit counts with: that of the last one's own
    /// certificate. Only where none is here, that of the later commit whose
    /// headers led down to it (a pulled block's) stands in for it. Never its
    /// header's.
    fn placed_view(&self) -> ViewNumber {
        self.certified.map(|(_, view)| view).or_else(|| self.placed.as_ref().map(|(_, _, qc)| qc.view)).unwrap_or(0)
    }

    /// The verified commits certified after the placed one ([`Self::placed_view`])
    /// and before `view` that are not placed, C among them, and the last one
    /// placed with its own certificate where a block has to show it
    /// ([`Self::show_base`]): each with its view.
    fn passed(&self, view: ViewNumber) -> Vec<(B256, ViewNumber)> {
        let floor = self.placed_view();
        let base = self.certified.filter(|(_, base_view)| self.show_base && *base_view < view);
        let head = self.unplaced_head().into_iter();
        let known = self.pending.iter().chain(&self.aside).map(|(hash, qc)| (*hash, qc)).chain(head).filter(|(hash, qc)| qc.block_hash == *hash);
        known.filter(|(_, qc)| qc.view > floor && qc.view < view).map(|(hash, qc)| (hash, qc.view)).chain(base).collect()
    }

    /// C with its certificate while it is above the placed commit and not shown
    /// on it.
    fn unplaced_head(&self) -> Option<(B256, &QuorumCertificate)> {
        let CommittedHead::Known { hash, .. } = self.head else { return None };
        let (placed, ..) = self.placed.as_ref()?;
        self.head_qc.as_ref().filter(|_| *placed != hash).map(|qc| (hash, qc))
    }

    /// The commits certified before `view` and not placed ([`Self::passed`])
    /// that neither the links from `block` down nor the execution layer's
    /// chain below one of them ([`Self::rows`]) meet. A commit is met by its
    /// hash: its own header, and what is below it, may be missing.
    fn not_met(&self, block: B256, view: ViewNumber, imported_parents: Option<&HashMap<B256, B256>>) -> Vec<(B256, ViewNumber)> {
        self.not_shown(self.passed(view), block, imported_parents)
    }

    /// What a signature for `block` waits for: [`Self::not_met`] of any view,
    /// and while a verified commit is not placed the last placed one too. A
    /// block that stands on such a commit is signed for once it is shown on
    /// the placed one, also where that commit's own header is missing.
    fn holding(&self, block: B256, imported_parents: &HashMap<B256, B256>) -> Vec<(B256, ViewNumber)> {
        let mut owed = self.passed(ViewNumber::MAX);
        let placed = self.placed.as_ref().map(|(hash, ..)| (*hash, self.placed_view()));
        if let Some(placed) = placed.filter(|(hash, _)| !owed.is_empty() && owed.iter().all(|(commit, _)| commit != hash)) {
            owed.push(placed);
        }
        self.not_shown(owed, block, Some(imported_parents))
    }

    /// Those of `owed` that neither the links from `block` down nor
    /// [`Self::rows`] meet.
    fn not_shown(
        &self,
        mut owed: Vec<(B256, ViewNumber)>,
        block: B256,
        imported_parents: Option<&HashMap<B256, B256>>,
    ) -> Vec<(B256, ViewNumber)> {
        // The last commit placed with its own certificate, genesis before it.
        let base = self.certified.map_or(self.genesis, |(hash, _)| hash);
        let mut cursor = block;
        for _ in 0..=MAX_LINKS {
            owed.retain(|(hash, _)| *hash != cursor && !self.rows.contains(&(cursor, *hash)));
            if owed.is_empty() || cursor == base {
                break;
            }
            // The parent alone is enough, also where its height is not known.
            let imported = || imported_parents.and_then(|parents| parents.get(&cursor).copied());
            let Some(parent) = self.links.get(&cursor).map(|(_, parent)| *parent).or_else(imported) else {
                break;
            };
            cursor = parent;
        }
        // A lock joined to the placed commit shows that one.
        let placed = self.placed.as_ref().map(|(hash, ..)| *hash);
        owed.retain(|(hash, _)| (*hash != base && Some(*hash) != placed) || !self.above_joined_lock(block, *hash));
        owed
    }

    /// The highest of [`Self::not_met`].
    fn passed_over(&self, block: B256, view: ViewNumber, imported_parents: Option<&HashMap<B256, B256>>) -> Option<(B256, ViewNumber)> {
        self.not_met(block, view, imported_parents).into_iter().max_by_key(|(_, view)| *view)
    }

    /// The commits below C by their view that its links do not show yet.
    pub(super) fn head_passes_over(&self, imported_parents: &HashMap<B256, B256>) -> Option<(B256, ViewNumber)> {
        let CommittedHead::Known { hash, .. } = self.head else { return None };
        self.passed_over(hash, self.head_view(), Some(imported_parents))
    }

    /// The commits that hold the votes for `block`, with their heights where
    /// known.
    pub(super) fn held_by(&self, block: B256, imported_parents: &HashMap<B256, B256>) -> Vec<(B256, Option<u64>)> {
        self.holding(block, imported_parents).into_iter().map(|(hash, _)| (hash, self.height_of(&hash))).collect()
    }

    /// The execution layer's chain holds the commit `low` below `top`.
    pub(super) fn join_rows(&mut self, top: B256, low: B256) {
        let waits: HashSet<B256> =
            self.pending.iter().chain(&self.aside).map(|(hash, _)| *hash).chain(self.unplaced_head().map(|(hash, _)| hash)).chain(self.certified.map(|(hash, _)| hash)).chain(self.placed.as_ref().map(|(hash, ..)| *hash)).collect();
        self.rows.retain(|(_, commit)| waits.contains(commit));
        if waits.contains(&low) && !self.rows.contains(&(top, low)) {
            self.rows.push((top, low));
            self.changes += 1;
            self.resolve();
        }
    }

    fn passes_over(&self, block: B256, view: ViewNumber, imported_parents: Option<&HashMap<B256, B256>>) -> bool {
        self.passed_over(block, view, imported_parents).is_some()
    }

    /// The commit that holds a signature for `block`, or for a child of it,
    /// while the headers do not show it on that chain ([`Self::holding`]).
    pub(super) fn holds_votes(&self, block: B256, imported_parents: &HashMap<B256, B256>) -> Option<(B256, ViewNumber)> {
        self.holding(block, imported_parents).into_iter().max_by_key(|(_, view)| *view)
    }

    /// Places the commits passed over whose headers are here by now: each
    /// shown on the placed commit's chain holds nothing any more.
    fn place_passed(&mut self) {
        let mut passed = self.passed(ViewNumber::MAX);
        passed.sort_by_key(|(_, view)| *view);
        for (hash, view) in passed {
            let known = self.pending.iter().chain(&self.aside).find(|(commit, qc)| *commit == hash && qc.view == view);
            if let Some(qc) = known.filter(|_| self.links.contains_key(&hash)).map(|(_, qc)| qc.clone()) {
                self.place_shown(hash, &qc);
            }
        }
    }

    /// C becomes the placed commit when its links lead down to that one, or
    /// when nothing was placed before. The way down is walked once, however
    /// the headers come.
    fn place_head(&mut self) {
        let (CommittedHead::Known { hash, height }, Some(qc)) = (self.head, self.head_qc.clone()) else {
            return;
        };
        let Some((placed, at, _)) = &self.placed else {
            // The first one stands on genesis as any other on the last.
            if qc.block_hash != hash || !self.passes_over(hash, qc.view, None) {
                self.set_placed(hash, height, qc);
            }
            return;
        };
        if *placed == hash {
            self.place_shown(hash, &qc);
            return;
        }
        let (placed, at) = (*placed, *at);
        let mut cursor = self.head_way.filter(|(top, _)| *top == hash).map_or(hash, |(_, cursor)| cursor);
        while let Some((height, parent)) = self.links.get(&cursor) {
            if *height <= at {
                self.place_shown(hash, &qc);
                break;
            }
            cursor = *parent;
        }
        self.head_way = Some((hash, cursor));
        // Rows joined a lock to the placed commit: links down to it will do.
        if !self.links.contains_key(&cursor) && self.ways.iter().any(|way| way.low.0 == placed && (way.joined || way.done)) {
            self.place_shown(hash, &qc);
        }
    }

    /// Compares `lock` with C by links from now on, wherever either moves.
    /// `joined`: the execution layer's chain leads from one to the other.
    fn open_way(&mut self, lock: QuorumCertificate, verified: bool, joined: bool) {
        let (CommittedHead::Known { hash, height }, Some(low_qc)) = (self.head, self.head_qc.clone()) else {
            return;
        };
        self.ways.clear();
        self.way_lock = Some((lock.block_hash, lock.view));
        self.add_way(Way {
            at: lock.block_hash,
            top: lock,
            verified,
            low: (hash, height),
            low_qc,
            long: false,
            joined,
            first: joined,
            done: false,
        });
    }

    /// Adds `way` and takes it on, which ends one that stands on a lock
    /// compared already. Only where that leaves too many one is given up: one
    /// done before any other, never the oldest (votes go by it) or the lock.
    fn add_way(&mut self, way: Way) {
        self.ways.push(way);
        self.follow_ways(None);
        if self.ways.len() > MAX_WAYS {
            let lost = self.ways.remove(self.ways.iter().skip(1).position(|way| way.done).map_or(1, |index| index + 1));
            if !lost.done {
                tracing::error!(target: "n42::cl::committed_head", lock = %lost.top.block_hash, view = lost.top.view,
                    "too many locks whose headers down to the first commit are missing; one is compared no more");
            }
        }
    }

    /// The first commit and the locks that verify, while links have not
    /// decided.
    pub(super) fn compared_first_commit(&self) -> Option<ComparedCommit> {
        // Only with the commit's own certificate: a pulled block's names one
        // above it, at another height.
        let open = |way: &&Way| way.first && way.verified && !way.done && way.low_qc.block_hash == way.low.0;
        let way = self.ways.iter().find(open)?;
        let locks = self.ways.iter().filter(open).filter(|other| other.low == way.low).map(|way| (way.top.clone(), way.joined));
        Some((way.low, way.low_qc.clone(), locks.collect()))
    }

    /// [`Self::compared_first_commit`] of an earlier run, all verified: ahead
    /// of what the start itself has to compare.
    pub(super) fn resume_first_commit(&mut self, (low, low_qc, locks): ComparedCommit) {
        let own = std::mem::take(&mut self.ways);
        let kept = locks.into_iter().map(|(top, joined)| Way {
            at: top.block_hash,
            top,
            verified: true,
            low,
            low_qc: low_qc.clone(),
            long: false,
            joined,
            first: true,
            done: false,
        });
        for way in kept.chain(own) {
            self.add_way(way);
        }
        self.way_lock = None;
    }

    /// The start's lock against C where the links do not decide yet.
    pub(super) fn follow_lock(&mut self, lock: &QuorumCertificate) {
        let (CommittedHead::Known { hash, height }, Some(qc)) = (self.head, self.head_qc.clone()) else {
            return;
        };
        if self.conflict.is_some() || lock.view < qc.view {
            return;
        }
        let waited = self.wait_lock.replace(Box::new((lock.clone(), true)));
        let relation = self.admits(hash, height, &qc);
        self.wait_lock = waited;
        if relation == Relation::Undecided {
            self.open_way(lock.clone(), true, false);
        }
    }

    /// Whether [`Self::note_way_lock`] has not seen `lock` yet.
    pub(super) fn way_wants(&self, lock: &QuorumCertificate) -> bool {
        self.conflict.is_none()
            && self.ways.first().is_some_and(|way| lock.view >= way.low_qc.view)
            && self.way_lock != Some((lock.block_hash, lock.view))
    }

    /// The lock moved while an earlier one is compared: it gets a way of its
    /// own to the same commit.
    pub(super) fn note_way_lock(&mut self, lock: &QuorumCertificate, verified: bool) {
        self.way_lock = Some((lock.block_hash, lock.view));
        if let Some(older) = self.ways.first().filter(|_| verified) {
            let (low, low_qc, first) = (older.low, older.low_qc.clone(), older.first);
            self.add_way(Way {
                at: lock.block_hash,
                top: lock.clone(),
                verified,
                low,
                low_qc,
                long: false,
                joined: false,
                first,
                done: false,
            });
        }
    }

    /// Whether `hash` is only looked for to follow a long way.
    pub(super) fn only_followed(&self, hash: B256) -> bool {
        self.ways.iter().any(|way| !way.done && way.at == hash && way.long && way.top.block_hash != hash)
            && !self.pending.iter().chain(&self.aside).any(|(commit, _)| *commit == hash)
    }

    /// Takes every way on, by the links kept and by `given` (a hash-checked
    /// link: the block, its height and parent). The commit met: done. Another
    /// block at its height or below: the conflict.
    pub(super) fn follow_ways(&mut self, given: Option<(B256, (u64, B256))>) {
        for mut way in std::mem::take(&mut self.ways) {
            // Whether the way is still to be kept.
            let kept = loop {
                if way.done || way.at == way.low.0 {
                    way.done = true;
                    break true;
                }
                // From where an older one goes on, or started, it is the same.
                let meets = |older: &Way| older.verified && older.low == way.low && (way.at == older.at || way.at == older.top.block_hash);
                if self.ways.iter().any(meets) {
                    break false;
                }
                let given = given.filter(|(hash, _)| *hash == way.at).map(|(_, link)| link);
                let Some((height, parent)) = self.links.get(&way.at).copied().or(given) else {
                    break true;
                };
                if way.at == way.top.block_hash {
                    way.long = height.saturating_sub(way.low.1) > MAX_LINKS as u64 / 2;
                }
                if height <= way.low.1 {
                    self.way_conflict(&way);
                    break false;
                }
                way.at = parent;
            };
            if kept {
                self.ways.push(way);
            }
        }
        // Nothing left to compare, and C is judged by its own links.
        if self.ways.iter().all(|way| way.done && !matches!(self.head, CommittedHead::Known { hash, .. } if hash == way.low.0)) {
            self.ways.clear();
        }
    }

    fn way_conflict(&mut self, way: &Way) {
        if !way.verified {
            if !self.barred.contains(&way.top.block_hash) {
                self.barred.push(way.top.block_hash);
            }
            tracing::error!(target: "n42::cl::committed_head", lock = %way.top.block_hash, commit = %way.low.0,
                "the headers show a lock that does not verify on another chain than the first commit: no proof, and no vote on it");
            return;
        }
        if self.conflict.is_none() {
            let other = (way.top.block_hash, self.links.get(&way.top.block_hash).map(|(height, _)| *height));
            tracing::error!(target: "n42::cl::committed_head", commit = %way.low.0, height = way.low.1, commit_view = way.low_qc.view,
                lock = %other.0, lock_view = way.top.view, "the headers show the lock and the first commit on different chains");
            self.conflict =
                Some(ChConflict { head: (way.low.0, Some(way.low.1)), head_qc: Some(way.low_qc.clone()), first_view: None, other, other_qc: way.top.clone() });
        }
    }

    /// Whether `block` is a lock joined to C by the execution layer's chain
    /// or shown on it by a way followed to its end, or descends from one.
    fn stands_on_joined_lock(&self, block: B256, imported_parents: &HashMap<B256, B256>) -> bool {
        let CommittedHead::Known { hash: head, .. } = self.head else {
            return false;
        };
        let tops =
            self.ways.iter().filter(|way| way.low.0 == head && (way.joined || way.done)).map(|way| way.top.block_hash);
        let tops: Vec<B256> = tops.chain(self.rows.iter().filter(|(_, low)| *low == head).map(|(top, _)| *top)).collect();
        self.stands_on(block, &tops, imported_parents)
    }

    /// Whether `block` is one of `tops` or descends from one.
    fn stands_on(&self, block: B256, tops: &[B256], imported_parents: &HashMap<B256, B256>) -> bool {
        let mut cursor = block;
        for _ in 0..=if tops.is_empty() { 0 } else { VOTE_WALK_BOUND } {
            if tops.contains(&cursor) {
                return true;
            }
            let Some((_, parent)) = self.step(cursor, Some(imported_parents)) else {
                return false;
            };
            cursor = parent;
        }
        false
    }

    /// The locks still compared with the first commit.
    #[cfg(test)]
    pub(super) fn open_ways(&self) -> usize {
        self.ways.iter().filter(|way| !way.done).count()
    }

    /// A verified commit of `hash` (its QC names it or a descendant the
    /// caller hash-linked down to it).
    pub(super) fn note_commit(&mut self, hash: B256, qc: QuorumCertificate) {
        if let Some((_, view)) = self.certified.as_mut().filter(|(block, _)| *block == qc.block_hash) {
            *view = qc.view.min(*view);
        }
        self.note_view(&qc, true);
        self.judge(Some((hash, &qc)));
        if self.conflict.is_some() {
            return;
        }
        let own_of_placed = qc.block_hash == hash && self.placed.as_ref().is_some_and(|(placed, ..)| *placed == hash);
        if own_of_placed || !matches!(self.head, CommittedHead::Known { hash: head, .. } if head == hash) {
            self.place_shown(hash, &qc);
        }
        if matches!(self.head, CommittedHead::Known { hash: head, .. } if head == hash) {
            // Its own certificate after its anchor's.
            if qc.block_hash == hash {
                self.ways.iter_mut().filter(|way| way.low.0 == hash).for_each(|way| way.low_qc = qc.clone());
            }
            if qc.block_hash == hash && !self.views_compare() {
                self.head_qc = Some(qc);
                self.resolve();
            }
            return;
        }
        if self.pending.iter().any(|(pending, _)| *pending == hash) {
            return;
        }
        self.pending.push_back((hash, qc));
        while self.pending.len() > MAX_PENDING {
            // The lowest view: the newest decide the head. Set aside, not
            // forgotten: it may stand on another chain.
            let lowest = self.pending.iter().enumerate().min_by_key(|(_, (_, qc))| qc.view).map(|(index, _)| index);
            if let Some((hash, qc)) = lowest.and_then(|index| self.pending.remove(index)) {
                tracing::warn!(target: "n42::cl::committed_head", %hash, "too many verified commits not placed against the committed head; setting the lowest aside");
                self.set_aside(hash, qc);
            }
        }
        self.resolve();
    }

    /// Whether the rule is on and holds no certificate of `qc`'s view and
    /// block (`commit`: no commit QC).
    pub(super) fn wants(&self, qc: &QuorumCertificate, commit: bool) -> bool {
        self.active
            && qc.view > 0
            && self
                .by_view
                .get(&qc.view)
                .is_none_or(|(held, held_commit)| held.block_hash != qc.block_hash || (commit && !held_commit))
    }

    /// Whether `qc` is a verified commit QC noted before.
    pub(super) fn is_commit(&self, qc: &QuorumCertificate) -> bool {
        self.by_view.get(&qc.view).is_some_and(|(held, commit)| *commit && held.block_hash == qc.block_hash)
    }

    /// A verified certificate that brings no commit to place: it is compared
    /// with every commit.
    pub(super) fn judge_view(&mut self, qc: &QuorumCertificate, commit: bool) {
        self.note_view(qc, commit);
        self.judge(None);
    }

    /// Keeps the verified `qc`. Against one of its view for another block no
    /// height is needed.
    fn note_view(&mut self, qc: &QuorumCertificate, commit: bool) {
        if !self.active || qc.view == 0 {
            return;
        }
        let Some((held, held_commit)) = self.by_view.get_mut(&qc.view) else {
            self.by_view.insert(qc.view, (qc.clone(), commit));
            self.stale = true;
            self.reopen(qc.view);
            if self.by_view.len() > MAX_VIEWS {
                // The lowest view goes: never the highest one, nor one of a
                // commit still compared.
                let (open, highest) = (self.open(None), self.by_view.last_key_value().map(|(view, _)| *view));
                let goes = |view: &ViewNumber, held: &QuorumCertificate| Some(*view) != highest && !open.contains(&held.block_hash);
                let old = self.by_view.iter().find(|(view, (held, _))| goes(view, held)).map(|(view, _)| *view);
                match old {
                    Some(view) => self.by_view.remove(&view),
                    None => self.by_view.pop_first().map(|(_, held)| held),
                };
            }
            return;
        };
        if held.block_hash == qc.block_hash {
            if commit && !*held_commit {
                (*held, *held_commit) = (qc.clone(), true);
                self.stale = true;
                self.reopen(qc.view);
            }
            return;
        }
        if self.conflict.is_none() {
            let held = held.clone();
            tracing::error!(target: "n42::cl::committed_head", view = qc.view, first = %held.block_hash, second = %qc.block_hash,
                "two verified certificates of one view for two blocks");
            let side = |hash: B256| (hash, self.links.get(&hash).map(|(height, _)| *height));
            self.conflict = Some(ChConflict {
                first_view: None,
                head: side(held.block_hash),
                head_qc: Some(held.clone()),
                other: side(qc.block_hash),
                other_qc: qc.clone(),
            });
        }
    }

    /// Something new of `view`: a base of that view or a later one says nothing
    /// about it.
    fn reopen(&mut self, view: ViewNumber) {
        if self.base.as_ref().is_some_and(|base| view <= base.view) {
            self.base = None;
        }
    }

    /// Whether a certificate kept of `view` or an earlier one is for `hash`.
    fn certified_up_to(&self, view: ViewNumber, hash: B256) -> bool {
        self.by_view.range(..=view).any(|(_, (qc, _))| qc.block_hash == hash)
    }

    /// The view from which certificates are compared: that of the base when every
    /// commit compared is later, the base or shown right below it, else 0 (all).
    /// A block of a later view has to stand on the base, and with it on every
    /// commit before it; where the links do not show the one they do not show the
    /// other.
    fn compared_from(&self, given: Option<(B256, &QuorumCertificate)>) -> ViewNumber {
        #[cfg(test)]
        if self.compare_all {
            return 0;
        }
        let Some(base) = self.base.as_ref().filter(|_| self.aside.is_empty() && self.apart.is_empty()) else {
            return 0;
        };
        let head = if let CommittedHead::Known { hash, .. } = self.head {
            Some((hash, self.head_qc.as_ref().map_or(0, |qc| qc.view)))
        } else {
            None
        };
        let placed = self.placed.as_ref().map(|(hash, _, qc)| (*hash, qc.view));
        let given = given.map(|(hash, qc)| (hash, qc.view));
        let waits = self.pending.iter().map(|(hash, qc)| (*hash, qc.view));
        let mut compared = waits.chain(head).chain(placed).chain(self.certified).chain(given);
        // The last one placed with its own certificate is compared by those kept.
        let before = self.certified.is_some_and(|(hash, view)| hash != base.hash && view <= base.view);
        let settled = !before && compared.all(|(hash, view)| view > base.view || self.right_below(base.hash, hash));
        if settled { base.view } else { 0 }
    }

    /// Whether the links lead from `top` to `block` in a few steps.
    fn right_below(&self, top: B256, block: B256) -> bool {
        let below = |at: &B256| self.links.get(at).map(|(_, parent)| *parent);
        std::iter::successors(Some(top), below).take(BASE_WALK).any(|at| at == block)
    }

    /// After a comparison from `from` that found nothing: the last commit kept
    /// becomes the base when its links lead down over every commit since.
    fn move_base(&mut self, from: ViewNumber) {
        if (from == 0 && self.base.is_some()) || !self.aside.is_empty() || !self.apart.is_empty() {
            return;
        }
        let since = || self.by_view.range(from.saturating_add(1)..).filter(|(_, (_, commit))| *commit);
        let Some((view, hash)) = since().next_back().map(|(view, (qc, _))| (*view, qc.block_hash)) else { return };
        let mut owed: B256Set = since().map(|(_, (qc, _))| qc.block_hash).chain(self.base.as_ref().map(|base| base.hash)).collect();
        if !owed.iter().all(|commit| self.links.contains_key(commit)) {
            return;
        }
        let mut at = hash;
        loop {
            owed.remove(&at);
            if owed.is_empty() {
                break;
            }
            let Some((_, parent)) = self.links.get(&at) else { return };
            at = *parent;
        }
        let stops = self.stops.clone();
        self.base = (stops.len() <= MAX_BASE_STOPS).then_some(Base { hash, view, stops });
    }

    /// Whether the header of `hash` can change what the last comparison found:
    /// a way ended there, or a certificate is for that block.
    fn concerns(&self, hash: B256) -> bool {
        self.stops.contains(&hash) || self.by_view.values().any(|(qc, _)| qc.block_hash == hash) || self.open(None).contains(&hash)
    }

    /// The commits compared with every certificate of a later view: those that
    /// wait or are set aside, C, the placed one and the last placed with a
    /// certificate of its own, and the one at hand. Of the others each
    /// certificate is compared with the last ones before it
    /// ([`Self::settled`], [`Self::fork`]).
    fn open(&self, given: Option<B256>) -> HashSet<B256> {
        let waits = self.pending.iter().chain(&self.aside).map(|(hash, _)| *hash);
        let head = if let CommittedHead::Known { hash, .. } = self.head { Some(hash) } else { None };
        let placed = self.placed.as_ref().map(|(hash, ..)| *hash).into_iter().chain(self.certified.map(|(hash, _)| hash));
        waits.chain(head).chain(placed).chain(given).collect()
    }

    /// The commits kept by view, those of `from` on, that are not in `open`, the
    /// lowest view first.
    fn settled(&self, open: &HashSet<B256>, from: ViewNumber) -> Vec<(ViewNumber, B256)> {
        let commits = self.by_view.range(from..).filter(|(_, (qc, commit))| *commit && !open.contains(&qc.block_hash));
        commits.map(|(view, (qc, _))| (*view, qc.block_hash)).collect()
    }

    /// Everything verified, by block, of the certificates kept by view those of
    /// `from` on: the one place that says whose certificate one is.
    fn verified<'a>(&'a self, given: Option<(B256, &'a QuorumCertificate)>, from: ViewNumber) -> B256Map<Verified<'a>> {
        let mut verified: B256Map<Verified<'a>> = B256Map::default();
        for (_, (qc, commit)) in self.by_view.range(from..) {
            verified.entry(qc.block_hash).or_default().add_own(qc, *commit);
        }
        let head = match (self.head, &self.head_qc) {
            (CommittedHead::Known { hash, .. }, Some(qc)) => Some((hash, qc)),
            _ => None,
        };
        let waits = self.pending.iter().chain(&self.aside).map(|(hash, qc)| (*hash, qc));
        let placed = self.placed.as_ref().map(|(hash, _, qc)| (*hash, qc));
        for (hash, qc) in waits.chain(head).chain(placed).chain(given).filter(|(_, qc)| qc.view > 0) {
            let entry = verified.entry(hash).or_default();
            if qc.block_hash == hash {
                entry.add_own(qc, true);
            } else {
                entry.add_covered(qc);
            }
        }
        verified
    }

    /// The height of `block` for a report: its header's, or the one C or the
    /// placed commit came with.
    fn height_of(&self, block: &B256) -> Option<u64> {
        let head = if let CommittedHead::Known { hash, height } = self.head { (hash == *block).then_some(height) } else { None };
        let placed = || self.placed.as_ref().filter(|(hash, ..)| hash == block).map(|(_, height, _)| *height);
        self.links.get(block).map(|(height, _)| *height).or(head).or_else(placed)
    }

    /// Compares every certificate with every commit ([`Self::fork`]); `given`: a
    /// commit about to be noted, with the certificate it comes with. Run when a
    /// certificate or a header came, and only where that one can change the
    /// answer.
    fn judge(&mut self, given: Option<(B256, &QuorumCertificate)>) {
        if !self.active {
            return;
        }
        // The lock a start compares the first commit with.
        if let Some((lock, true)) = self.wait_lock.as_deref().cloned() {
            self.note_view(&lock, false);
        }
        if self.conflict.is_some() {
            return;
        }
        let known = |(hash, qc): (B256, &QuorumCertificate)| qc.block_hash == hash && self.is_commit(qc) && self.open(None).contains(&hash);
        if !self.stale && given.is_none_or(known) {
            return;
        }
        self.stale = false;
        let open = self.open(given.map(|(hash, _)| hash));
        if self.base.as_ref().is_some_and(|base| !self.links.contains_key(&base.hash) || !self.by_view.contains_key(&base.view)) {
            self.base = None;
        }
        let mut from = self.compared_from(given);
        let (found, met, mut stops) = loop {
            let settled = self.settled(&open, from);
            self.follow_ends(open.iter().copied().chain(settled.iter().map(|(_, hash)| *hash)).collect());
            let compared = self.fork(given, &open, &settled, from);
            if compared.0.is_none() || from == 0 {
                break compared;
            }
            // The conflict is named as the whole comparison names it.
            from = 0;
        };
        stops.extend(self.ends.values().copied());
        stops.extend(self.base.iter().flat_map(|base| &base.stops).copied());
        self.stops = stops;
        if found.is_none() {
            self.move_base(from);
        }
        // Shown below the placed commit: done, its own header is not needed.
        self.aside.retain(|(hash, _)| !met.contains(hash));
        self.apart.retain(|hash| !met.contains(hash));
        if let Some(found) = found {
            tracing::error!(target: "n42::cl::committed_head", head = %found.head.0, head_height = ?found.head.1, head_view = found.head_qc.as_ref().map(|qc| qc.view),
                other = %found.other.0, other_height = ?found.other.1, other_view = found.other_qc.view, first_view = ?found.first_view,
                "a verified commit and a certificate of a later view for a block that does not stand on it, or two commits on different chains");
            self.conflict = Some(found);
        }
    }

    /// Follows the links down from each of `commits`, the lowest first: a higher
    /// one goes on from where that one ended.
    fn follow_ends(&mut self, mut commits: Vec<B256>) {
        commits.sort_by_cached_key(|commit| self.links.get(commit).map(|(height, _)| *height));
        let mut ends: B256Map<B256> = B256Map::default();
        for block in commits {
            let mut at = self.ends.get(&block).copied().unwrap_or(block);
            loop {
                if let Some(end) = ends.get(&at).or_else(|| self.ends.get(&at)).filter(|end| at != block && **end != at) {
                    at = *end;
                } else if let Some((_, parent)) = self.links.get(&at) {
                    at = *parent;
                } else {
                    break;
                }
            }
            ends.insert(block, at);
        }
        self.ends = ends;
    }

    /// The rule. K is a commit, B another block with a verified certificate *of
    /// its own* of a later view: B has to stand on K. Any one of these shows
    /// that it does not:
    ///
    /// * (a) the links from K lead down to B;
    /// * (b) the links from B lead down to K's height, and K is not there;
    /// * (c) the links from B lead down to a block (B itself may be that one)
    ///   committed in an earlier view than K, and do not meet K. K's header is
    ///   not needed. Genesis is a commit of view 0;
    /// * (d) the headers of both are here and B is at K's height or below it. No
    ///   links between them are needed.
    ///
    /// Heights are those of the blocks' own headers, here and checked against
    /// the hash, or one less for the parent such a header names; one that C or
    /// the placed commit came with does not count.
    ///
    /// Two commits of which the links from the higher one pass the height of the
    /// other without it are on different chains whatever their views are, also
    /// where a certificate only covers one of them. Nothing else is concluded:
    /// a header that is missing, and a certificate of an earlier view for a
    /// block beside or below K, show nothing.
    ///
    /// Views are those of the certificates, never those of headers.
    ///
    /// Every certificate is compared, whatever its view and whichever came
    /// first: with the commits of `open` and the last of `settled` before it,
    /// where that one has no header here also with the last that has one.
    /// A way ends at the first certified block that has the rest to show itself,
    /// so that the ways together are little longer than the chain. Of the
    /// certificates kept by view those of `from` on are compared
    /// ([`Self::compared_from`]).
    ///
    /// With the conflict come the commits that the last placed one's links meet
    /// and the blocks whose missing header ended a way.
    fn fork(
        &self,
        given: Option<(B256, &QuorumCertificate)>,
        open: &HashSet<B256>,
        settled: &[(ViewNumber, B256)],
        from: ViewNumber,
    ) -> (Option<ChConflict>, B256Set, B256Set) {
        let verified = self.verified(given, from);
        let own_height = |block: &B256| self.links.get(block).map(|(height, _)| *height);
        // A commit, the certificate it counts with, its height.
        let commit = |hash: &B256| Some((*hash, verified.get(hash)?.committed()?, own_height(hash)));
        let commits: Vec<_> = open.iter().filter_map(commit).collect();
        // The last settled commit before `view` but `block` itself, and the last
        // whose header is here: only that one is known to stand on those before.
        let before = |view: ViewNumber, block: B256| {
            let earlier = settled.partition_point(|(at, _)| *at < view);
            let mut earlier = settled[..earlier].iter().rev().map(|(_, hash)| *hash).filter(|hash| *hash != block);
            let last = earlier.next();
            let known = last.into_iter().chain(earlier).find(|hash| self.links.contains_key(hash));
            [last, known.filter(|known| Some(*known) != last)]
        };
        // The latest first.
        let mut tops: Vec<(B256, &Verified<'_>)> = verified.iter().map(|(hash, block)| (*hash, block)).collect();
        tops.sort_by_key(|(_, block)| std::cmp::Reverse(block.highest.map(|qc| qc.view)));
        // For each block those its links were followed to.
        let mut on: B256Map<Vec<B256>> = B256Map::default();
        let mut stops = B256Set::default();
        for (top, block) in tops {
            let is_open = open.contains(&top);
            let view = block.highest.map_or(0, |qc| qc.view);
            let own = block.highest.or(block.covered);
            let start = own_height(&top);
            let below = |height: Option<u64>| is_open && height.zip(start).is_some_and(|(height, start)| height <= start);
            let mut owed: Vec<_> =
                commits.iter().filter(|(hash, qc, height)| *hash != top && (qc.view < view || below(*height))).copied().collect();
            owed.extend(before(view, top).into_iter().flatten().filter(|hash| !open.contains(hash)).filter_map(|hash| commit(&hash)));
            let mut tallest = owed.iter().filter_map(|(_, _, height)| *height).max();
            // The commit of the earliest view on the way so far.
            let mut first: Option<(B256, &QuorumCertificate)> = None;
            let (mut at, mut height) = (top, start);
            while let Some(own) = own.filter(|_| !owed.is_empty()) {
                let here = verified.get(&at);
                if let Some(here) = here {
                    if let (Some((commit, qc)), Some(high)) = (first, here.highest.filter(|_| at != top))
                        && high.view > qc.view
                    {
                        return (Some(self.conflict_of((commit, qc), (at, high), None)), B256Set::default(), stops);
                    }
                    if let Some(qc) = here.committed().filter(|qc| first.is_none_or(|(_, first)| qc.view < first.view)) {
                        first = Some((at, qc));
                    }
                    if let Some(index) = owed.iter().position(|(hash, ..)| *hash == at) {
                        owed.swap_remove(index);
                        tallest = owed.iter().filter_map(|(_, _, height)| *height).max();
                        on.entry(top).or_default().push(at);
                    }
                }
                // (d) at the block itself, (b) below it.
                if let Some(height) = height.filter(|height| tallest.is_some_and(|tallest| tallest >= *height))
                    && let Some((hash, qc, _)) = owed.iter().find(|(_, _, commit)| commit.is_some_and(|commit| commit >= height))
                {
                    return (Some(self.conflict_of((*hash, *qc), (top, own), None)), B256Set::default(), stops);
                }
                let earlier = here.and_then(Verified::committed).map(|qc| qc.view);
                let earlier = if at == self.genesis && at != B256::ZERO { Some(0) } else { earlier };
                if let Some(earlier) = earlier
                    && let Some((hash, qc)) = owed.iter().find_map(|(hash, ..)| Some((*hash, verified.get(hash)?.commit_between(earlier, view)?)))
                {
                    let again = (at == top).then_some((top, earlier));
                    return (Some(self.conflict_of((hash, qc), (top, own), again)), B256Set::default(), stops);
                }
                // What this block has to show by a certificate of its own is not
                // followed further from here.
                if let Some(high) = here.and_then(|here| here.highest).filter(|_| at != top) {
                    let last = before(high.view, at);
                    let count = owed.len();
                    owed.retain(|(hash, ..)| {
                        !(open.contains(hash) || last.contains(&Some(*hash)))
                            || verified.get(hash).is_none_or(|commit| commit.last_view() >= high.view)
                    });
                    if owed.len() < count {
                        tallest = owed.iter().filter_map(|(_, _, height)| *height).max();
                        on.entry(top).or_default().push(at);
                    }
                    if owed.is_empty() {
                        break;
                    }
                }
                let Some((linked, parent)) = self.links.get(&at) else {
                    stops.insert(at);
                    break;
                };
                if *linked == 0 || height.is_some_and(|height| height != *linked) {
                    break;
                }
                (at, height) = (*parent, Some(linked - 1));
            }
        }
        // (a) where B's header is missing: the way down from K ends in B.
        for (hash, qc, _) in commits.iter().copied().chain(settled.iter().filter_map(|(_, hash)| commit(hash))) {
            if let Some(end) = self.ends.get(&hash).filter(|end| **end != hash)
                && let Some(high) = verified.get(end).and_then(|block| block.highest).filter(|high| high.view > qc.view)
            {
                return (Some(self.conflict_of((hash, qc), (*end, high), None)), B256Set::default(), stops);
            }
        }
        let mut met = B256Set::default();
        if let Some((base, base_view)) = self.certified {
            let mut next = vec![base];
            while let Some(at) = next.pop() {
                next.extend(on.get(&at).into_iter().flatten().filter(|hash| met.insert(**hash)));
            }
            met.retain(|hash| verified.get(hash).and_then(Verified::committed).is_some_and(|qc| qc.view < base_view));
        }
        (None, met, stops)
    }

    /// The two as they are reported: C first where it is one of them, else the
    /// later one.
    fn conflict_of(
        &self,
        commit: (B256, &QuorumCertificate),
        later: (B256, &QuorumCertificate),
        first_view: Option<(B256, ViewNumber)>,
    ) -> ChConflict {
        let is_head = matches!(self.head, CommittedHead::Known { hash, .. } if hash == commit.0);
        let (head, other) = if is_head { (commit, later) } else { (later, commit) };
        ChConflict {
            head: (head.0, self.height_of(&head.0)),
            head_qc: Some(head.1.clone()),
            first_view,
            other: (other.0, self.height_of(&other.0)),
            other_qc: other.1.clone(),
        }
    }

    /// Verified commits whose place under C is not proven.
    pub(super) fn aside_commits(&self) -> Vec<(B256, Option<u64>)> {
        self.aside.iter().map(|(hash, _)| (*hash, self.links.get(hash).map(|(height, _)| *height))).collect()
    }

    /// What the execution layer's chain, which holds C, says about a commit
    /// set aside: below C on it (done), or another block stands there, which
    /// C's links have to show ([`Self::descend`]).
    pub(super) fn settle_aside(&mut self, hash: B256, on_chain: bool) {
        let (CommittedHead::Known { .. }, true, Some(index)) =
            (self.head, self.links.contains_key(&hash), self.aside.iter().position(|(aside, _)| *aside == hash))
        else {
            return;
        };
        if on_chain {
            if self.placed.as_ref().is_some_and(|(placed, ..)| *placed == hash)
                && let (CommittedHead::Known { hash, height }, Some(qc)) = (self.head, self.head_qc.clone())
            {
                // Another one between the two: looked at again.
                if self.passes_over(hash, qc.view, None) {
                    return;
                }
                self.set_placed(hash, height, qc);
            }
            self.aside.remove(index);
            self.apart.retain(|apart| *apart != hash);
        } else if !self.apart.contains(&hash) {
            self.apart.push(hash);
            self.descend();
        }
    }

    /// Follows C's links down to the commits of [`Self::apart`]: one of them
    /// met is on C's chain, another block at its height is the conflict.
    fn descend(&mut self) {
        let CommittedHead::Known { hash: head, height: head_height } = self.head else {
            return;
        };
        self.apart.retain(|apart| self.aside.iter().any(|(aside, _)| aside == apart));
        let mut cursor = self.descent.take();
        while let Some((hash, height)) =
            self.apart.iter().filter_map(|hash| self.links.get(hash).map(|(height, _)| (*hash, *height))).max_by_key(|(_, height)| *height)
        {
            // A commit above the way already gone: from C again.
            let mut at = cursor.filter(|(_, at)| *at >= height).unwrap_or((head, head_height));
            while at.1 > height {
                match self.links.get(&at.0) {
                    Some((linked, parent)) if *linked == at.1 => at = (*parent, at.1 - 1),
                    _ => {
                        self.descent = Some(at);
                        return;
                    }
                }
            }
            cursor = Some(at);
            self.apart.retain(|apart| *apart != hash);
            let Some(index) = self.aside.iter().position(|(aside, _)| *aside == hash) else {
                continue;
            };
            let (_, qc) = self.aside.remove(index);
            if at.0 != hash {
                self.set_conflict((head, head_height), (hash, height), qc);
            }
        }
    }

    /// Whether votes wait for [`Self::descend`].
    pub(super) fn has_apart(&self) -> bool {
        !self.apart.is_empty()
    }

    /// Whether the verified commit `hash` ends the wait of a start without
    /// one: its view is above the lock's,
    /// or it is the lock's block, or the lock's block descends from it. The
    /// lock is what protects a commit; this decides only when the member votes.
    fn admits(&self, hash: B256, height: u64, qc: &QuorumCertificate) -> Relation {
        let Some((lock, _)) = self.wait_lock.as_deref().filter(|(lock, _)| lock.view >= qc.view) else {
            return Relation::Extends;
        };
        if lock.block_hash == qc.block_hash {
            return Relation::Extends;
        }
        if lock.view == qc.view {
            return Relation::Conflict;
        }
        match self.links.get(&lock.block_hash) {
            // At or below C with a higher view: on no one chain.
            Some((lock_height, _)) if *lock_height <= height => Relation::Conflict,
            Some((lock_height, _)) => self.relation(lock.block_hash, *lock_height, hash, height, MAX_LINKS as u64),
            None => Relation::Undecided,
        }
    }

    /// The pending commits [`Self::admits`] cannot judge by links, each with
    /// its height, and the lock's block.
    pub(super) fn undecided_wait(&self) -> Option<(Vec<(B256, u64)>, B256)> {
        let (lock, _) = self.wait_lock.as_deref().filter(|_| self.head == CommittedHead::Unavailable && self.conflict.is_none())?;
        let known = self.pending.iter().filter_map(|(hash, _)| self.links.get(hash).map(|(height, _)| (*hash, *height)));
        Some((known.collect(), lock.block_hash))
    }

    /// The execution layer's chain joins the pending commit `hash` to the
    /// lock's block: the wait ends with it. That is no proof: the two stay
    /// compared by links ([`Self::ways`]) while votes go by the lock.
    pub(super) fn admit(&mut self, hash: B256) {
        let Some(index) = self.pending.iter().position(|(pending, _)| *pending == hash) else {
            return;
        };
        if self.head == CommittedHead::Unavailable
            && let Some((height, _)) = self.links.get(&hash).copied()
            && let Some((_, qc)) = self.pending.remove(index)
        {
            let lock = self.wait_lock.take();
            self.take_first_commit(hash, height, qc);
            if let Some((lock, verified)) = lock.map(|lock| *lock) {
                self.open_way(lock, verified, true);
            }
            self.resolve();
        }
    }

    /// Whether the lock is a certificate not compared yet.
    pub(super) fn lock_unjudged(&self, lock: &QuorumCertificate) -> bool {
        self.conflict.is_none() && self.lock_refused != Some((lock.block_hash, lock.view)) && self.wants(lock, false)
    }

    /// The lock, once `verified` is known: a certificate like any other
    /// ([`Self::fork`]). One that does not verify proves nothing.
    pub(super) fn judge_lock(&mut self, lock: &QuorumCertificate, verified: bool) {
        if verified {
            self.judge_view(lock, false);
        } else {
            self.lock_refused = Some((lock.block_hash, lock.view));
        }
    }

    /// What [`Self::descend`] found over links that are not kept.
    fn set_conflict(&mut self, head: (B256, u64), other: (B256, u64), other_qc: QuorumCertificate) {
        if self.conflict.is_none() {
            tracing::error!(target: "n42::cl::committed_head", head = %head.0, head_height = head.1,
                other = %other.0, other_height = other.1,
                "two verified commits on different chains: no vote extends both");
            self.conflict = Some(ChConflict {
                first_view: None,
                head: (head.0, Some(head.1)),
                head_qc: self.head_qc.clone(),
                other: (other.0, Some(other.1)),
                other_qc,
            });
        }
    }

    /// The end of the wait: the first verified commit whose height is known
    /// becomes C. The only way out of [`CommittedHead::Unavailable`] but the
    /// start at genesis; every road (the start's sources, a pulled block, an
    /// own commit, a peer's answer) leads here through [`Self::note_commit`]
    /// and, after a start that found none, [`Self::admits`].
    fn take_first_commit(&mut self, hash: B256, height: u64, qc: QuorumCertificate) {
        self.head = CommittedHead::Known { hash, height };
        self.head_qc = Some(qc);
        self.wait_lock = None;
    }

    /// C moves up to `hash` without links to the old one, which is set aside.
    fn jump_to(&mut self, hash: B256, height: u64, qc: QuorumCertificate) {
        self.descent = None;
        if let (CommittedHead::Known { hash: old, .. }, Some(old_qc)) = (self.head, self.head_qc.replace(qc)) {
            self.set_aside(old, old_qc);
        }
        self.head = CommittedHead::Known { hash, height };
    }

    fn set_aside(&mut self, hash: B256, qc: QuorumCertificate) {
        if !self.aside.iter().any(|(aside, _)| *aside == hash) {
            if qc.view < self.placed_view() && !self.links.contains_key(&hash) {
                tracing::warn!(target: "n42::cl::committed_head", commit = %hash, view = qc.view, placed_view = self.placed_view(),
                    "a verified commit older than the last placed one is kept and compared; no vote waits for it");
            }
            self.aside.push((hash, qc));
        }
        let placed_view = self.placed_view();
        let old = |qc: &QuorumCertificate| qc.view < placed_view;
        while self.aside.iter().filter(|(_, qc)| old(qc)).count() > MAX_OLD_ASIDE {
            let views = || self.aside.iter().map(|(_, qc)| qc).filter(|qc| old(qc)).map(|qc| qc.view);
            let (lowest, highest) = (views().min(), views().max());
            let middle = |(_, qc): &(B256, QuorumCertificate)| old(qc) && Some(qc.view) != lowest && Some(qc.view) != highest;
            let Some(middle) = self.aside.iter().position(middle) else { break };
            let (lost, qc) = self.aside.remove(middle);
            tracing::warn!(target: "n42::cl::committed_head", %lost, view = qc.view, placed_view,
                "too many verified commits older than the last placed one whose headers are missing; one is looked for no more");
        }
        if self.aside.len() > MAX_ASIDE {
            let views = || self.aside.iter().map(|(_, qc)| qc.view);
            let (lowest, highest) = (views().min(), views().max());
            let middle = views().position(|view| Some(view) != lowest && Some(view) != highest).unwrap_or(0);
            let (lost, qc) = self.aside.remove(middle);
            tracing::error!(target: "n42::cl::committed_head", %lost, view = qc.view,
                "too many verified commits whose place under the committed head is not proven; one is lost");
        }
    }

    /// Whether a lower view than C's says that a block is below C: only when
    /// C's certificate names C itself. A pulled block carries its anchor's,
    /// whose view is that of a block above it.
    fn views_compare(&self) -> bool {
        matches!((self.head, &self.head_qc), (CommittedHead::Known { hash, .. }, Some(qc)) if qc.block_hash == hash)
    }

    fn head_view(&self) -> ViewNumber {
        self.head_qc.as_ref().map_or(0, |qc| qc.view)
    }

    /// Lets the commits set aside go that links show on C's chain or beside it
    /// ([`Self::fork`] has found the second).
    fn settle_by_links(&mut self) {
        let CommittedHead::Known { hash: head, height: head_height } = self.head else {
            return;
        };
        let height_of = |hash: &B256| self.links.get(hash).map(|(height, _)| *height).filter(|height| *height <= head_height);
        let Some(lowest) = self.aside.iter().filter_map(|(hash, _)| height_of(hash)).min() else {
            return;
        };
        // One way down from C for all of them.
        let (mut at, mut height) = (head, head_height);
        while height > lowest
            && let Some((_, parent)) = self.links.get(&at).filter(|(linked, _)| *linked == height)
        {
            (at, height) = (*parent, height - 1);
        }
        // At or above the height reached a commit is on that way or beside it.
        let decided: Vec<bool> = self.aside.iter().map(|(hash, _)| height_of(hash).is_some_and(|its| its >= height)).collect();
        let mut decided = decided.into_iter();
        self.aside.retain(|_| !decided.next().unwrap_or(false));
    }

    /// Places every pending commit whose relation to C is decidable, lowest
    /// first: one that extends C becomes C, one at or below C on its chain
    /// is dropped, one on another chain is a conflict (kept pending: votes
    /// keep waiting, the service halts). Strict: hash-checked links only.
    fn resolve(&mut self) {
        self.place_pending();
        self.place_passed();
        self.place_head();
        if !self.aside.is_empty() {
            self.settle_by_links();
        }
        if !self.apart.is_empty() {
            self.descend();
        }
    }

    fn place_pending(&mut self) {
        // Set aside by its view while its height was not known.
        if let CommittedHead::Known { height: head_height, .. } = self.head {
            let above = |hash: &B256| self.links.get(hash).is_some_and(|(height, _)| *height > head_height);
            let (above, aside) = std::mem::take(&mut self.aside).into_iter().partition(|(hash, _)| above(hash));
            self.aside = aside;
            self.pending.extend::<Vec<_>>(above);
        }
        loop {
            let mut placed = false;
            // Nor does one hold anything whose certificate is of a lower view
            // than the last placed commit's, also where C is a pulled block.
            let head_view = if self.views_compare() { self.head_view() } else { self.placed_view() };
            if head_view > 0 {
                let (lower, pending): (VecDeque<_>, _) =
                    self.pending.drain(..).partition(|(hash, qc)| qc.view < head_view && !self.links.contains_key(hash));
                self.pending = pending;
                lower.into_iter().for_each(|(hash, qc)| self.set_aside(hash, qc));
            }
            let mut order: Vec<(usize, u64)> = self
                .pending
                .iter()
                .enumerate()
                .filter_map(|(i, (hash, _))| self.links.get(hash).map(|(height, _)| (i, *height)))
                .collect();
            order.sort_by_key(|(_, height)| *height);
            for (index, height) in order {
                let (hash, qc) = self.pending[index].clone();
                match self.head {
                    CommittedHead::Unavailable | CommittedHead::Genesis => match self.admits(hash, height, &qc) {
                        Relation::Extends => {
                            self.take_first_commit(hash, height, qc);
                            self.pending.remove(index);
                            placed = true;
                        }
                        Relation::Ancestor | Relation::Conflict | Relation::Undecided => {}
                    },
                    CommittedHead::Known { hash: head, height: head_height } => {
                        match self.relation(hash, height, head, head_height, MAX_LINKS as u64) {
                            Relation::Extends => {
                                if hash != head {
                                    self.head = CommittedHead::Known { hash, height };
                                    self.head_qc = Some(qc);
                                }
                                self.pending.remove(index);
                                placed = true;
                            }
                            Relation::Ancestor => {
                                self.pending.remove(index);
                                placed = true;
                            }
                            // Found by [`Self::fork`]; it stays.
                            Relation::Conflict => {}
                            // The higher one counts, joined or not.
                            Relation::Undecided if height > head_height => {
                                self.pending.remove(index);
                                self.jump_to(hash, height, qc);
                                placed = true;
                            }
                            // Below C and not joined: nothing waits for it.
                            Relation::Undecided => {
                                self.pending.remove(index);
                                self.set_aside(hash, qc);
                                placed = true;
                            }
                        }
                    }
                }
                if placed {
                    break;
                }
            }
            if !placed {
                return;
            }
        }
    }

    /// The height and parent of `hash`, from its hash-checked link.
    pub(super) fn link(&self, hash: &B256) -> Option<(u64, B256)> {
        self.links.get(hash).copied()
    }

    /// The parent and height of `hash`: its link; with `loose`, else the
    /// parent the import recorded under a linked parent.
    pub(super) fn step(&self, hash: B256, imported_parents: Option<&HashMap<B256, B256>>) -> Option<(u64, B256)> {
        if let Some(link) = self.links.get(&hash) {
            return Some(*link);
        }
        let parent = *imported_parents?.get(&hash)?;
        let (parent_height, _) = self.links.get(&parent)?;
        Some((parent_height + 1, parent))
    }

    /// The block at height `at` on `from`'s chain (`from` at `from_height`),
    /// by links, at most `bound` steps.
    fn ancestor_at(
        &self,
        from: B256,
        from_height: u64,
        at: u64,
        bound: u64,
        imported_parents: Option<&HashMap<B256, B256>>,
    ) -> Option<B256> {
        if at > from_height || from_height - at > bound {
            return None;
        }
        let mut cursor = from;
        let mut height = from_height;
        while height > at {
            let (h, parent) = self.step(cursor, imported_parents)?;
            if h != height {
                return None;
            }
            cursor = parent;
            height -= 1;
        }
        Some(cursor)
    }

    fn relation(&self, a: B256, a_height: u64, b: B256, b_height: u64, bound: u64) -> Relation {
        self.relation_with(a, a_height, b, b_height, bound, None)
    }

    fn relation_with(
        &self,
        a: B256,
        a_height: u64,
        b: B256,
        b_height: u64,
        bound: u64,
        imported_parents: Option<&HashMap<B256, B256>>,
    ) -> Relation {
        if a == b {
            return Relation::Extends;
        }
        if a_height == b_height {
            return Relation::Conflict;
        }
        if a_height > b_height {
            match self.ancestor_at(a, a_height, b_height, bound, imported_parents) {
                Some(found) if found == b => Relation::Extends,
                Some(_) => Relation::Conflict,
                None => Relation::Undecided,
            }
        } else {
            match self.ancestor_at(b, b_height, a_height, bound, imported_parents) {
                Some(found) if found == a => Relation::Ancestor,
                Some(_) => Relation::Conflict,
                None => Relation::Undecided,
            }
        }
    }

    /// Whether `block` is known not to be on the chain that ends in `tip`.
    pub(super) fn is_off_chain(&self, block: B256, tip: B256, imported_parents: &HashMap<B256, B256>) -> bool {
        let (Some((height, _)), Some((tip_height, _))) =
            (self.step(block, Some(imported_parents)), self.step(tip, Some(imported_parents)))
        else {
            return false;
        };
        matches!(
            self.relation_with(tip, tip_height, block, height, VOTE_WALK_BOUND, Some(imported_parents)),
            Relation::Ancestor | Relation::Conflict
        )
    }

    /// The first block whose header link the rule lacks on the way from
    /// `from` down to C's height (0 for genesis; `from` itself when C is not
    /// known): what the service fetches so a wait can end.
    fn missing_below(&self, from: B256, imported_parents: Option<&HashMap<B256, B256>>) -> Option<B256> {
        self.missing_above(from, self.floor(), imported_parents)
    }

    const fn floor(&self) -> u64 {
        match self.head {
            CommittedHead::Known { height, .. } => height,
            CommittedHead::Genesis => 0,
            CommittedHead::Unavailable => u64::MAX,
        }
    }

    fn missing_above(&self, from: B256, floor: u64, imported_parents: Option<&HashMap<B256, B256>>) -> Option<B256> {
        let mut cursor = from;
        for _ in 0..=VOTE_WALK_BOUND {
            let (height, parent) = match self.step(cursor, imported_parents) {
                Some(step) => step,
                None => return Some(cursor),
            };
            if height <= floor.saturating_add(1) || floor == u64::MAX {
                return None;
            }
            cursor = parent;
        }
        None
    }

    /// See [`Self::missing_below`]: what votes wait for (for every pending
    /// commit, the way down to those apart, `block`), then the headers of
    /// the commits set aside, for which nothing waits.
    pub(super) fn missing_links(&self, block: Option<B256>, imported_parents: &HashMap<B256, B256>) -> (Vec<B256>, Vec<B256>) {
        if !self.active {
            return (Vec::new(), Vec::new());
        }
        let mut wanted: Vec<B256> = self.pending.iter().filter_map(|(hash, _)| self.missing_below(*hash, None)).collect();
        // Waiting for a first commit: the lock's chain down to each.
        if let Some((commits, lock)) = self.undecided_wait().filter(|(_, lock)| *lock != B256::ZERO) {
            wanted.extend(commits.iter().find_map(|(_, height)| self.missing_above(lock, *height, None)));
        }
        wanted.extend(self.descent.map(|(hash, _)| hash).filter(|hash| !self.links.contains_key(hash)));
        // A commit passed over: its way down to the placed one and C's way,
        // whichever is whole first decides.
        if let CommittedHead::Known { hash, .. } = self.head
            && self.holds_votes(hash, imported_parents).is_some()
        {
            // Before a commit is placed the head's way leads down to the lowest
            // one whose header is here, or to genesis.
            let passed = self.passed(ViewNumber::MAX);
            let known = passed.iter().filter_map(|(commit, _)| self.links.get(commit)).map(|(height, _)| *height).min();
            let floor = self.placed.as_ref().map(|(_, height, _)| *height);
            wanted.extend(passed.iter().filter_map(|(commit, _)| match floor {
                Some(floor) => self.missing_above(*commit, floor, None),
                None => (!self.links.contains_key(commit)).then_some(*commit),
            }));
            wanted.extend(match floor {
                Some(_) => self.missing_to_placed(),
                None => self.missing_above(hash, known.map_or(0, |height| height.saturating_sub(1)), None),
            });
        }
        // Nothing waits for the headers below a lock joined to C.
        let block = block.filter(|block| !self.stands_on_joined_lock(*block, imported_parents));
        wanted.extend(block.and_then(|block| self.missing_below(block, Some(imported_parents))));
        let mut seen = HashSet::new();
        wanted.retain(|hash| seen.insert(*hash));
        // One set aside is looked for at its height: its own header.
        let ways = self.ways.iter().filter(|way| !way.done).map(|way| way.at);
        // And the way from C down to the placed commit, which the execution
        // layer waits for.
        let unplaced = self.missing_to_placed();
        // The own headers of C and of the placed commit: their heights are part
        // of the comparison ([`Self::fork`]), and a start or the bound on the
        // links may have left them out.
        let head = if let CommittedHead::Known { hash, .. } = self.head { Some(hash) } else { None };
        let own = head.into_iter().chain(self.placed.as_ref().map(|(hash, ..)| *hash));
        let aside = self.aside.iter().map(|(hash, _)| *hash).chain(ways).chain(unplaced).chain(own).filter(|hash| !self.links.contains_key(hash) && seen.insert(*hash));
        let aside = aside.collect();
        (wanted, aside)
    }

    /// The first header missing on the way from C down to the placed commit.
    /// None over more blocks than half of [`MAX_LINKS`]: reading them would
    /// push out the links votes need, and a pull or the execution layer's
    /// chain joins the two.
    fn missing_to_placed(&self) -> Option<B256> {
        let (CommittedHead::Known { hash, height }, Some((placed, at, _))) = (self.head, &self.placed) else {
            return None;
        };
        let (_, cursor) = self.head_way.filter(|(top, _)| *top == hash && hash != *placed)?;
        (height.saturating_sub(*at) <= MAX_LINKS as u64 / 2 && !self.links.contains_key(&cursor)).then_some(cursor)
    }

    /// The first of [`Self::missing_links`].
    pub(super) fn missing_link(&self, block: Option<B256>, imported_parents: &HashMap<B256, B256>) -> Option<B256> {
        let (wanted, aside) = self.missing_links(block, imported_parents);
        wanted.first().or_else(|| aside.first()).copied()
    }

    /// While a verified commit's own header is missing:
    /// whether `block` is it, the lock's block or a descendant of either by
    /// the links held; `None` when no commit is missing. A block that is needs
    /// no more: both are at or above C, on its chain.
    fn beside_missing_commit(&self, block: B256, imported_parents: &HashMap<B256, B256>, lock: B256) -> Option<bool> {
        let (missing, _) = self.pending.iter().max_by_key(|(_, qc)| qc.view)?;
        let mut cursor = block;
        for _ in 0..=VOTE_WALK_BOUND {
            if cursor == *missing || (lock != B256::ZERO && cursor == lock) {
                return Some(true);
            }
            let Some((_, parent)) = self.step(cursor, Some(imported_parents)) else {
                break;
            };
            cursor = parent;
        }
        Some(false)
    }

    /// A verified commit without its header that `block`'s chain should hold
    /// and does not: its certificate is later than C's, so it stands on C, and
    /// the links from `block` (the block voted for, or the parent built on)
    /// lead down to C (`genesis` before the first commit) without meeting it.
    /// `None` while a link is missing on the way.
    pub(super) fn unmet_commit(
        &self,
        block: B256,
        genesis: B256,
        imported_parents: &HashMap<B256, B256>,
    ) -> Option<(B256, ViewNumber)> {
        let (head, head_height) = match self.head {
            CommittedHead::Known { hash, height } => (hash, height),
            CommittedHead::Genesis => (genesis, 0),
            CommittedHead::Unavailable => return None,
        };
        let later = self.pending.iter().filter(|(hash, qc)| qc.view > self.head_view() && !self.links.contains_key(hash));
        let mut owed: Vec<(B256, ViewNumber)> = later.map(|(hash, qc)| (*hash, qc.view)).collect();
        let mut cursor = block;
        for _ in 0..=VOTE_WALK_BOUND {
            owed.retain(|(hash, _)| *hash != cursor);
            if owed.is_empty() || cursor == head {
                break;
            }
            // Below C and not C: another chain, which the relation refuses.
            let (_, parent) = self.step(cursor, Some(imported_parents)).filter(|(height, _)| *height > head_height)?;
            cursor = parent;
        }
        owed.into_iter().max_by_key(|(_, view)| *view).filter(|_| cursor == head)
    }

    /// The verdict for endorsing `block` (`genesis`: the genesis block's
    /// hash; `imported_parents`: the parents the import recorded; `lock`: the
    /// block of the lock, zero when a waiting commit is above it).
    pub(super) fn verdict(&self, block: B256, genesis: B256, imported_parents: &HashMap<B256, B256>, lock: B256) -> ChVerdict {
        self.held(block, imported_parents, self.verdict_by_head(block, genesis, imported_parents, lock))
    }

    /// An allowed signature waits while a verified commit holds it
    /// ([`Self::holds_votes`]); one refused stays refused.
    fn held(&self, block: B256, imported_parents: &HashMap<B256, B256>, verdict: ChVerdict) -> ChVerdict {
        if self.active && verdict == ChVerdict::Allow && self.holds_votes(block, imported_parents).is_some() {
            return ChVerdict::Wait(PASSED_OVER);
        }
        verdict
    }

    fn verdict_by_head(&self, block: B256, genesis: B256, imported_parents: &HashMap<B256, B256>, lock: B256) -> ChVerdict {
        if !self.active {
            return ChVerdict::Allow;
        }
        if self.write_blocked {
            return ChVerdict::Wait("committed-head marker write failed");
        }
        if self.conflict.is_some() {
            return ChVerdict::Wait("two verified commits on different chains");
        }
        if self.has_apart() {
            return ChVerdict::Wait(APART);
        }
        let Some((height, _)) = self.step(block, Some(imported_parents)) else {
            return ChVerdict::Wait("the block's height is not known");
        };
        if self.stands_on(block, &self.barred, imported_parents) {
            return ChVerdict::Refuse(BARRED);
        }
        if self.unmet_commit(block, genesis, imported_parents).is_some() {
            return ChVerdict::Wait(UNMET_COMMIT);
        }
        let on_missing = match self.beside_missing_commit(block, imported_parents, lock) {
            Some(false) => return ChVerdict::Wait(MISSING_COMMIT),
            shown => shown.is_some(),
        };
        match self.head {
            CommittedHead::Unavailable => ChVerdict::Wait("no verified committed head"),
            CommittedHead::Genesis => {
                if genesis == B256::ZERO {
                    return ChVerdict::Wait("the genesis block is not known");
                }
                match self.relation_with(block, height, genesis, 0, VOTE_WALK_BOUND, Some(imported_parents)) {
                    Relation::Extends => ChVerdict::Allow,
                    Relation::Ancestor | Relation::Conflict => ChVerdict::Refuse("the block's chain does not lead to the genesis block"),
                    Relation::Undecided if on_missing => ChVerdict::Allow,
                    Relation::Undecided => ChVerdict::Wait("no commit yet: the block's ancestry to genesis is not known"),
                }
            }
            CommittedHead::Known { hash, height: head_height } => {
                match self.relation_with(block, height, hash, head_height, VOTE_WALK_BOUND, Some(imported_parents)) {
                    Relation::Extends | Relation::Ancestor => ChVerdict::Allow,
                    Relation::Conflict => ChVerdict::Refuse("the block does not extend the committed head"),
                    Relation::Undecided if on_missing || self.stands_on_joined_lock(block, imported_parents) => ChVerdict::Allow,
                    Relation::Undecided => ChVerdict::Wait("the block's ancestry to the committed head is not known"),
                }
            }
        }
    }

    /// The verdict for a block still to be built on `parent` (the leader's
    /// reservation before the seal): the child extends C only when the
    /// parent is C or extends it.
    pub(super) fn child_verdict(&self, parent: B256, genesis: B256, imported_parents: &HashMap<B256, B256>, lock: B256) -> ChVerdict {
        let block = if parent == B256::ZERO { genesis } else { parent };
        self.held(block, imported_parents, self.child_verdict_by_head(parent, genesis, imported_parents, lock))
    }

    fn child_verdict_by_head(&self, parent: B256, genesis: B256, imported_parents: &HashMap<B256, B256>, lock: B256) -> ChVerdict {
        if !self.active {
            return ChVerdict::Allow;
        }
        if self.write_blocked {
            return ChVerdict::Wait("committed-head marker write failed");
        }
        if self.conflict.is_some() {
            return ChVerdict::Wait("two verified commits on different chains");
        }
        if self.has_apart() {
            return ChVerdict::Wait(APART);
        }
        let parent = if parent == B256::ZERO { genesis } else { parent };
        if self.stands_on(parent, &self.barred, imported_parents) {
            return ChVerdict::Refuse(BARRED);
        }
        if self.unmet_commit(parent, genesis, imported_parents).is_some() {
            return ChVerdict::Wait(UNMET_COMMIT);
        }
        let on_missing = match self.beside_missing_commit(parent, imported_parents, lock) {
            Some(false) => return ChVerdict::Wait(MISSING_COMMIT),
            shown => shown.is_some(),
        };
        match self.head {
            CommittedHead::Unavailable => ChVerdict::Wait("no verified committed head"),
            CommittedHead::Genesis | CommittedHead::Known { .. } if on_missing && self.step(parent, Some(imported_parents)).is_none() => {
                ChVerdict::Allow
            }
            CommittedHead::Genesis => {
                if genesis == B256::ZERO {
                    return ChVerdict::Wait("the genesis block is not known");
                }
                if parent == genesis {
                    return ChVerdict::Allow;
                }
                let Some((height, _)) = self.step(parent, Some(imported_parents)) else {
                    return ChVerdict::Wait("the parent's height is not known");
                };
                match self.relation_with(parent, height, genesis, 0, VOTE_WALK_BOUND, Some(imported_parents)) {
                    Relation::Extends => ChVerdict::Allow,
                    Relation::Ancestor | Relation::Conflict => ChVerdict::Refuse("the parent's chain does not lead to the genesis block"),
                    Relation::Undecided if on_missing => ChVerdict::Allow,
                    Relation::Undecided => ChVerdict::Wait("no commit yet: the parent's ancestry to genesis is not known"),
                }
            }
            CommittedHead::Known { hash, height: head_height } => {
                if parent == hash {
                    return ChVerdict::Allow;
                }
                let Some((height, _)) = self.step(parent, Some(imported_parents)) else {
                    if self.stands_on_joined_lock(parent, imported_parents) {
                        return ChVerdict::Allow;
                    }
                    if parent == genesis {
                        return ChVerdict::Refuse("building on genesis below the committed head");
                    }
                    return ChVerdict::Wait("the parent's height is not known");
                };
                match self.relation_with(parent, height, hash, head_height, VOTE_WALK_BOUND, Some(imported_parents)) {
                    Relation::Extends => ChVerdict::Allow,
                    Relation::Ancestor | Relation::Conflict => {
                        ChVerdict::Refuse("the parent is not the committed head or a descendant")
                    }
                    Relation::Undecided if on_missing || self.stands_on_joined_lock(parent, imported_parents) => ChVerdict::Allow,
                    Relation::Undecided => ChVerdict::Wait("the parent's ancestry to the committed head is not known"),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(n: u8) -> B256 {
        B256::repeat_byte(n)
    }

    fn qc(view: u64, block: B256) -> QuorumCertificate {
        let mut qc = QuorumCertificate::genesis();
        qc.view = view;
        qc.block_hash = block;
        qc
    }

    /// genesis(0x01) <- a1(0x11) <- a2(0x12) <- a3(0x13); b2(0x22) on a1.
    fn chain() -> CommittedHeadRule {
        let mut rule = CommittedHeadRule { active: true, ..Default::default() };
        rule.note_link(h(0x11), 1, h(0x01));
        rule.note_link(h(0x12), 2, h(0x11));
        rule.note_link(h(0x13), 3, h(0x12));
        rule.note_link(h(0x22), 2, h(0x11));
        rule.note_link(h(0x23), 3, h(0x22));
        rule
    }

    /// A block committed in views 5, 3 and 9 counts with the lowest one, and the
    /// highest stays known: what is between two given views is looked for in both.
    #[test]
    fn a_block_committed_more_than_once_keeps_its_first_and_its_last_view() {
        let (five, three, nine) = (qc(5, h(0x12)), qc(3, h(0x12)), qc(9, h(0x12)));
        for order in orders(3) {
            let mut block = Verified::default();
            for at in &order {
                block.add_own([&five, &three, &nine][*at], true);
            }
            assert_eq!((block.committed().map(|qc| qc.view), block.last_view()), (Some(3), 9), "{order:?}");
            let between = |low, high| block.commit_between(low, high).map(|qc| qc.view);
            assert_eq!([between(1, 10), between(4, 10), between(3, 9), between(9, 12)], [Some(3), Some(9), None, None], "{order:?}");
        }
    }

    /// A certificate a case brings: a commit, a round-1 one, or a commit of the
    /// second block that covers the third, which is below it.
    #[derive(Debug, Clone, Copy)]
    enum Cert {
        Commit(u64, u8),
        Prepared(u64, u8),
        Covers(u64, u8, u8),
    }

    fn orders(n: usize) -> Vec<Vec<usize>> {
        if n == 0 {
            return vec![Vec::new()];
        }
        let shorter = orders(n - 1);
        shorter.iter().flat_map(|order| (0..n).map(|at| [&order[..at], &[n - 1], &order[at..]].concat())).collect()
    }

    /// The rule of [`CommittedHeadRule::fork`], each way to show it alone and
    /// what shows nothing. Every case in every order of the certificates, the
    /// headers before, between and after them, one by one and all in one call.
    ///
    /// The chain is 0x01 (genesis) <- 0x11 <- 0x12 <- 0x13 <- 0x14 <- 0x15, the other one
    /// 0x11 <- 0x22 <- 0x23 <- 0x24; 0x21 is beside 0x11. 0x99 has no header.
    #[test]
    fn a_later_certificate_beside_a_commit_is_the_conflict() {
        use Cert::{Commit, Covers, Prepared};
        type Link = (u8, u64, u8);
        const G: Link = (0x11, 1, 0x01);
        const TWO: Link = (0x12, 2, 0x11);
        const THREE: Link = (0x13, 3, 0x12);
        const FOUR: Link = (0x14, 4, 0x13);
        const TWO_B: Link = (0x22, 2, 0x11);
        const THREE_B: Link = (0x23, 3, 0x22);
        const FOUR_B: Link = (0x24, 4, 0x23);
        const ONE_B: Link = (0x21, 1, 0x01);
        let cases: &[(&str, &[Link], &[Cert], bool)] = &[
            ("a: the commit is the child", &[TWO], &[Commit(5, 0x12), Commit(9, 0x11)], true),
            ("a: the same of round 1", &[TWO], &[Commit(5, 0x12), Prepared(9, 0x11)], true),
            ("a: two headers", &[THREE, TWO], &[Commit(5, 0x13), Prepared(9, 0x11)], true),
            ("a: a header missing between", &[THREE], &[Commit(5, 0x13), Prepared(9, 0x11)], false),
            ("a: the parent certified before", &[TWO], &[Commit(5, 0x12), Commit(4, 0x11)], false),
            ("a: the child certified after", &[TWO], &[Commit(5, 0x11), Commit(9, 0x12)], false),
            ("b: a block above, of round 1", &[TWO, TWO_B, THREE_B], &[Commit(5, 0x12), Prepared(9, 0x23)], true),
            ("b: by the parent it names", &[TWO, THREE_B], &[Commit(5, 0x12), Prepared(9, 0x23)], true),
            ("b: a sibling", &[TWO, TWO_B], &[Commit(5, 0x12), Prepared(9, 0x22)], true),
            ("b: a block lower than the commit", &[TWO, ONE_B], &[Commit(5, 0x12), Prepared(9, 0x21)], true),
            ("b: a header missing between", &[TWO, FOUR_B], &[Commit(5, 0x12), Commit(9, 0x24)], false),
            ("b: of round 1 and earlier", &[TWO, TWO_B, THREE_B], &[Commit(5, 0x12), Prepared(4, 0x23)], false),
            ("d: a block two lower", &[FOUR, TWO_B], &[Commit(5, 0x14), Commit(9, 0x22)], true),
            ("d: the same of round 1", &[FOUR, TWO_B], &[Commit(5, 0x14), Prepared(9, 0x22)], true),
            ("d: the same height", &[THREE, THREE_B], &[Commit(5, 0x13), Commit(9, 0x23)], true),
            ("d: the same height, of round 1", &[THREE, THREE_B], &[Commit(5, 0x13), Prepared(9, 0x23)], true),
            ("d: lower on one chain, a header missing between", &[TWO, FOUR], &[Commit(5, 0x14), Prepared(9, 0x12)], true),
            ("d: of round 1 and earlier", &[FOUR, TWO_B], &[Commit(5, 0x14), Prepared(4, 0x22)], false),
            ("d: lower on one chain, committed before", &[TWO, FOUR], &[Commit(5, 0x14), Commit(4, 0x12)], false),
            ("d: the commit's header missing", &[THREE_B], &[Commit(5, 0x12), Prepared(9, 0x23)], false),
            ("d: the block's header missing", &[THREE], &[Commit(5, 0x13), Prepared(9, 0x99)], false),
            ("d: two higher", &[TWO, FOUR_B], &[Commit(5, 0x12), Prepared(9, 0x24)], false),
            ("d: covered and lower, no commit of its own", &[TWO, FOUR], &[Covers(9, 0x15, 0x12), Commit(5, 0x14)], false),
            ("b: certified between two commits", &[TWO, TWO_B, THREE], &[Commit(5, 0x12), Prepared(9, 0x22), Commit(20, 0x13)], true),
            ("b: the commit certified again later", &[TWO, TWO_B], &[Commit(5, 0x12), Commit(12, 0x12), Prepared(9, 0x22)], true),
            ("b: the commit only covered", &[TWO, TWO_B], &[Covers(9, 0x14, 0x12), Prepared(12, 0x22)], true),
            ("b: covered later than the certificate", &[TWO, TWO_B], &[Covers(9, 0x14, 0x12), Prepared(7, 0x22)], false),
            ("two commits, the earlier one higher", &[TWO, TWO_B, THREE_B], &[Commit(5, 0x12), Commit(4, 0x23)], true),
            ("two commits, the later one higher", &[TWO, TWO_B, THREE_B], &[Commit(5, 0x12), Commit(9, 0x23)], true),
            ("c: down to an earlier commit", &[THREE, TWO], &[Commit(3, 0x11), Commit(5, 0x99), Commit(9, 0x13)], true),
            ("c: the same of round 1", &[THREE, TWO], &[Commit(3, 0x11), Commit(5, 0x99), Prepared(9, 0x13)], true),
            ("c: the commit is met", &[THREE, TWO], &[Commit(3, 0x11), Commit(5, 0x12), Commit(9, 0x13)], false),
            ("c: a header missing between", &[THREE], &[Commit(3, 0x11), Commit(5, 0x99), Commit(9, 0x13)], false),
            ("c: down to a later one only", &[THREE, TWO], &[Commit(3, 0x11), Commit(2, 0x99), Commit(9, 0x13)], false),
            ("c: the certificate is the earlier one", &[THREE, TWO], &[Commit(3, 0x11), Commit(5, 0x99), Prepared(4, 0x13)], false),
            ("c: down to a prepared one only", &[THREE, TWO], &[Prepared(3, 0x11), Commit(5, 0x99), Commit(9, 0x13)], false),
            ("c: down to genesis", &[TWO, G], &[Commit(3, 0x99), Commit(5, 0x12)], true),
            ("c: down to genesis, of round 1", &[TWO, G], &[Commit(3, 0x99), Prepared(5, 0x12)], true),
            ("c: the block itself", &[], &[Commit(5, 0x11), Commit(10, 0x99), Commit(12, 0x11)], true),
            ("c: the block itself, of round 1", &[], &[Commit(5, 0x11), Commit(10, 0x99), Prepared(12, 0x11)], true),
            ("c: the block itself, its first of round 1", &[], &[Prepared(5, 0x11), Commit(10, 0x99), Commit(12, 0x11)], false),
            ("c: its lowest and highest count", &[], &[Commit(5, 0x11), Commit(7, 0x11), Commit(6, 0x99), Commit(12, 0x11)], true),
            ("c: the commit's highest counts", &[TWO], &[Commit(6, 0x11), Commit(3, 0x99), Commit(9, 0x99), Commit(12, 0x12)], true),
            ("without the earlier commit", &[], &[Commit(10, 0x99), Commit(12, 0x11)], false),
            ("a block certified again", &[], &[Commit(5, 0x11), Commit(12, 0x11)], false),
            ("another one after both", &[], &[Commit(5, 0x11), Commit(12, 0x11), Commit(14, 0x99)], false),
            // One that only covers a block is never its own.
            ("covered, a commit above it", &[G, TWO], &[Covers(9, 0x14, 0x11), Commit(5, 0x12)], false),
            ("covered without a header, a commit above it", &[TWO], &[Covers(9, 0x14, 0x11), Commit(5, 0x12)], false),
            ("covered, a commit two above it", &[TWO, THREE], &[Covers(9, 0x14, 0x11), Commit(5, 0x13)], false),
            ("covered and committed, a commit above it", &[G, TWO], &[Covers(9, 0x14, 0x11), Commit(4, 0x11), Commit(5, 0x12)], false),
            ("covered, down to an earlier commit", &[THREE, TWO], &[Commit(3, 0x11), Covers(9, 0x14, 0x13), Commit(5, 0x99)], false),
            ("covered, on another chain", &[TWO, TWO_B, THREE_B], &[Covers(9, 0x24, 0x23), Commit(5, 0x12)], true),
            ("covered, a later one passed over", &[G, TWO], &[Covers(9, 0x14, 0x11), Commit(10, 0x99), Commit(12, 0x12)], true),
        ];
        for (what, links, certs, found) in cases {
            for order in orders(certs.len()) {
                for headers in 0..=certs.len() {
                    let links: Vec<_> = links.iter().map(|(block, height, parent)| (h(*block), *height, h(*parent))).collect();
                    let [single, whole] = [false, true].map(|at_once| {
                        let mut rule = CommittedHeadRule { active: true, genesis: h(0x01), ..Default::default() };
                        for at in 0..=certs.len() {
                            if at == headers {
                                links.chunks(if at_once { links.len().max(1) } else { 1 }).for_each(|links| rule.note_links(links));
                            }
                            match order.get(at).map(|at| certs[*at]) {
                                Some(Commit(view, block)) => rule.note_commit(h(block), qc(view, h(block))),
                                Some(Prepared(view, block)) => rule.judge_view(&qc(view, h(block)), false),
                                Some(Covers(view, above, block)) => rule.note_commit(h(block), qc(view, h(above))),
                                None => {}
                            }
                        }
                        let waits = |(hash, qc): &(B256, QuorumCertificate)| (*hash, qc.view);
                        let (pending, aside): (HashSet<_>, HashSet<_>) = (rule.pending.iter().map(waits).collect(), rule.aside.iter().map(waits).collect());
                        (rule.conflict().is_some(), rule.head(), rule.placed().map(|(hash, ..)| *hash), pending, aside)
                    });
                    assert_eq!(single.0, *found, "{what}: order {order:?}, the headers at {headers}");
                    assert_eq!(single, whole, "{what}: order {order:?}, the headers at {headers}: in one call");
                }
            }
        }
    }

    /// Numbers from a seed (xorshift).
    struct Dice(u64);

    impl Dice {
        fn below(&mut self, n: u64) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            (self.0 >> 11) % n
        }

        fn one_in(&mut self, n: u64) -> bool {
            self.below(n) == 0
        }
    }

    /// Two rules told the same, one of which compares all certificates each time.
    struct Two {
        rules: [CommittedHeadRule; 2],
        /// The hash, the height and the parent; block 0 is genesis.
        tree: Vec<(B256, u64, usize)>,
        /// Blocks whose header was not told yet.
        late: Vec<usize>,
        dice: Dice,
        what: String,
        from_base: usize,
        /// Whether a base stood when a conflict was found.
        found: bool,
        /// Pulls of more blocks than [`BASE_WALK`] that ended.
        long_pulls: usize,
    }

    impl Two {
        fn new(seed: u64, calm: u64) -> Self {
            let mut dice = Dice(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
            let genesis = if dice.one_in(8) { B256::ZERO } else { far(0) };
            let rules = [false, true].map(|compare_all| CommittedHeadRule { active: true, genesis, compare_all, ..Default::default() });
            let what = format!("seed {seed}, one in {calm}");
            Self { rules, tree: vec![(far(0), 0, 0)], late: Vec::new(), dice, what, from_base: 0, found: false, long_pulls: 0 }
        }

        fn pick(&mut self, n: usize) -> usize {
            self.dice.below(n as u64) as usize
        }

        /// A new block on `parent`.
        fn grow(&mut self, parent: usize) -> usize {
            let n = self.tree.len();
            self.tree.push((far(n as u64), self.tree[parent].1 + 1, parent));
            n
        }

        /// Tells both and compares what they hold and answer. `false` once a
        /// conflict is found; which of several pairs it names is open in either.
        fn tell(&mut self, event: &str, blocks: &[usize], tell: impl Fn(&mut CommittedHeadRule)) -> bool {
            let stood = self.rules[0].base.is_some();
            self.rules.iter_mut().for_each(&tell);
            let any = self.pick(self.tree.len());
            let [quick, all] = &self.rules;
            let what = format!("{}: {event} {blocks:?} of {}", self.what, self.tree.len());
            assert_eq!(quick.conflict.is_some(), all.conflict.is_some(), "{what}: {:?} {:?}", quick.conflict, all.conflict);
            if quick.conflict.is_some() {
                self.found = stood;
                return false;
            }
            let held = |rule: &CommittedHeadRule| {
                (
                    (rule.head, rule.head_qc.clone(), rule.placed.clone(), rule.certified, rule.show_base),
                    (rule.pending.clone(), rule.aside.clone(), rule.apart.clone(), rule.rows.clone(), rule.barred.clone()),
                    (rule.open_ways(), rule.compared_first_commit(), rule.wait_lock.clone(), rule.missing_links(None, &HashMap::new())),
                )
            };
            assert_eq!(held(quick), held(all), "{what}");
            for block in blocks.iter().chain([&any]) {
                let (block, parents) = (self.tree[*block].0, HashMap::new());
                let answers = |rule: &CommittedHeadRule| {
                    let verdict = rule.verdict(block, far(0), &parents, B256::ZERO);
                    (verdict, rule.child_verdict(block, far(0), &parents, B256::ZERO), rule.missing_links(Some(block), &parents))
                };
                assert_eq!(answers(quick), answers(all), "{what}");
            }
            self.from_base += usize::from(quick.compared_from(None) > 0);
            true
        }

        fn header(&mut self, block: usize) -> bool {
            self.late.retain(|late| *late != block);
            let (hash, height, parent) = self.tree[block];
            let parent = self.tree[parent].0;
            block == 0 || self.tell("the header", &[block], |rule| rule.note_link(hash, height, parent))
        }

        /// The headers of `blocks`, to the first rule in one call.
        fn headers(&mut self, blocks: &[usize]) -> bool {
            self.late.retain(|late| !blocks.contains(late));
            let links: Vec<_> = blocks.iter().map(|at| (self.tree[*at].0, self.tree[*at].1, self.tree[self.tree[*at].2].0)).collect();
            self.tell("the headers", blocks, |rule| {
                links.chunks(if rule.compare_all { 1 } else { links.len() }).for_each(|links| rule.note_links(links));
            })
        }

        fn prepared(&mut self, view: u64, block: usize) -> bool {
            let qc = qc(view, self.tree[block].0);
            self.tell(&format!("round 1 in view {view}"), &[block], |rule| rule.judge_view(&qc, false))
        }

        /// `block` committed by the certificate of `by`.
        fn commit(&mut self, view: u64, block: usize, by: usize) -> bool {
            let (hash, qc) = (self.tree[block].0, qc(view, self.tree[by].0));
            self.tell(&format!("a commit in view {view} by {by}"), &[block], |rule| rule.note_commit(hash, qc.clone()))
        }

        /// What the execution layer's chain, its head `tip`, says of the commits
        /// that wait, true or now and then not.
        fn layer(&mut self, tip: usize) -> bool {
            let chain: Vec<B256> = std::iter::successors(Some(tip), |at| (*at > 0).then(|| self.tree[*at].2)).map(|at| self.tree[at].0).collect();
            let aside: Vec<B256> = self.rules[1].aside.iter().map(|(hash, _)| *hash).collect();
            for hash in aside {
                let on_chain = chain.contains(&hash) != self.dice.one_in(8);
                if !self.tell(&format!("the layer: {on_chain}"), &[tip], |rule| rule.settle_aside(hash, on_chain)) {
                    return false;
                }
            }
            let mut waits = self.rules[1].pending.iter().map(|(hash, _)| *hash).chain(self.rules[1].certified.map(|(hash, _)| hash));
            let Some(low) = waits.rfind(|hash| chain.contains(hash)) else { return true };
            let top = chain[self.pick(chain.len())];
            self.tell("the layer's row", &[tip], |rule| rule.join_rows(top, low))
        }

        /// `count` blocks on `tip` pulled below one certificate, from the lowest or
        /// from the highest, the certified one's own header last.
        fn pull(&mut self, tip: usize, count: usize, view: u64) -> Option<usize> {
            let mut blocks = Vec::new();
            for _ in 0..count {
                blocks.push(self.grow(*blocks.last().unwrap_or(&tip)));
            }
            let anchor = blocks.pop()?;
            if self.dice.one_in(2) {
                blocks.reverse();
            }
            for block in blocks {
                let before = self.dice.one_in(2);
                if (before && !self.header(block)) || !self.commit(view, block, anchor) || !(before || self.header(block)) {
                    return None;
                }
            }
            let ended = self.header(anchor) && self.commit(view, anchor, anchor);
            self.long_pulls += usize::from(ended && count > BASE_WALK);
            ended.then_some(anchor)
        }

        /// A commit K on `tip`, a commit X of a later view above a gap, on K or
        /// beside it, then the headers of the gap one by one with later certificates
        /// between them.
        fn gap(&mut self, tip: usize, view: &mut u64, certified: &mut Vec<(u64, usize, bool)>) -> Option<usize> {
            let ok = |went_on: bool| went_on.then_some(());
            let commit = self.grow(tip);
            *view += 1;
            ok(self.header(commit) && self.prepared(*view, commit) && self.commit(*view, commit, commit))?;
            certified.push((*view, commit, true));
            let mut at = if self.dice.one_in(3) { tip } else { commit };
            let mut missing = Vec::new();
            for _ in 0..1 + self.pick(5) {
                at = self.grow(at);
                missing.push(at);
            }
            if self.dice.one_in(2) {
                missing.reverse();
            }
            self.late.extend(&missing);
            for round in 0..2 + self.pick(3) {
                // X itself first, then blocks on it.
                at = self.grow(at);
                *view += 1;
                let own = !self.dice.one_in(8);
                ok(!own || self.header(at))?;
                ok(self.prepared(*view, at))?;
                let commits = round == 0 || self.dice.one_in(2);
                ok(!commits || self.commit(*view, at, at))?;
                certified.push((*view, at, commits));
                ok(own || self.header(at))?;
                if let Some(block) = missing.pop_if(|_| self.dice.one_in(2)) {
                    ok(self.header(block))?;
                }
            }
            if self.dice.one_in(2) && !missing.is_empty() {
                ok(self.headers(&missing))?;
                missing.clear();
            }
            while let Some(block) = missing.pop() {
                ok(self.header(block))?;
            }
            Some(at)
        }

        /// A new process on what the old one had on disk. `certified`: every
        /// certificate so far, its view, its block and whether it is a commit QC.
        fn start(&mut self, certified: &[(u64, usize, bool)]) -> bool {
            let kind = self.dice.below(4);
            let old = &self.rules[1];
            let (placed, head) = (old.placed.clone(), old.head_qc.clone().filter(|_| matches!(old.head, CommittedHead::Known { .. })));
            let compared = old.compared_first_commit();
            let known = if let CommittedHead::Known { hash, .. } = old.head { Some(hash) } else { None };
            let genesis = old.genesis;
            self.rules = [false, true].map(|compare_all| CommittedHeadRule { active: true, genesis, compare_all, ..Default::default() });
            let told: Vec<usize> = (1..self.tree.len()).filter(|at| !self.late.contains(at)).collect();
            let lock = certified.iter().max_by_key(|(view, ..)| *view).map(|(view, block, _)| qc(*view, self.tree[*block].0));
            if kind == 0 {
                // No commit in any file: the lock alone, verified or not.
                if let Some(lock) = lock {
                    let verified = !self.dice.one_in(3);
                    self.rules.iter_mut().for_each(|rule| rule.wait_lock = Some(Box::new((lock.clone(), verified))));
                }
            } else {
                if let Some((hash, height, qc)) = placed {
                    self.rules.iter_mut().for_each(|rule| rule.restore_placed(hash, height, qc.clone()));
                }
                match (known, head) {
                    (Some(hash), Some(qc)) => {
                        if !self.tell("a start", &[], |rule| rule.note_commit(hash, qc.clone())) {
                            return false;
                        }
                    }
                    _ => self.rules.iter_mut().for_each(CommittedHeadRule::set_genesis),
                }
                if let Some(compared) = compared {
                    self.rules.iter_mut().for_each(|rule| rule.resume_first_commit(compared.clone()));
                }
                // The lock, and commits of lower views from the other records.
                if let Some(lock) = lock.filter(|_| self.dice.one_in(2))
                    && !self.tell("the lock", &[], |rule| {
                        rule.judge_lock(&lock, true);
                        rule.follow_lock(&lock);
                    })
                {
                    return false;
                }
                for _ in 0..self.pick(4) {
                    if certified.is_empty() {
                        break;
                    }
                    let (view, block, commit) = certified[self.pick(certified.len())];
                    if commit && !self.commit(view, block, block) {
                        return false;
                    }
                }
                if !self.tell("shows the placed one", &[], CommittedHeadRule::show_placed) {
                    return false;
                }
            }
            // Kind 1: as from a snapshot, nothing below the committed head yet.
            let floor = known.and_then(|hash| self.tree.iter().position(|(block, ..)| *block == hash)).filter(|_| kind == 1).unwrap_or(0);
            for block in told {
                if block < floor {
                    self.late.push(block);
                } else if !self.header(block) {
                    return false;
                }
            }
            if kind == 0 && !certified.is_empty() {
                let (view, block, _) = certified[self.pick(certified.len())];
                let hash = self.tree[block].0;
                return self.commit(view, block, block) && self.tell("admitted", &[block], |rule| rule.admit(hash));
            }
            true
        }
    }

    /// Plays a chain of `blocks` views with forks, late headers, certificates out
    /// of order, pulls, starts and the layer's answers. `calm`: one step in so many
    /// is none of a healthy run. Returns after how many events a base stood, whether
    /// one stood when a conflict was found, and the pulls past [`BASE_WALK`].
    fn play_to_two(seed: u64, blocks: usize, calm: u64) -> (usize, bool, usize) {
        let mut two = Two::new(seed, calm);
        if two.dice.one_in(2) {
            two.rules.iter_mut().for_each(CommittedHeadRule::set_genesis);
        }
        let mut certified: Vec<(u64, usize, bool)> = Vec::new();
        let (mut view, mut tip) = (0, 0);
        let mut play = |two: &mut Two| -> Option<()> {
            let ok = |went_on: bool| went_on.then_some(());
            for _ in 0..blocks {
                view += 1 + if two.dice.one_in(calm) { two.dice.below(3) } else { 0 };
                if two.dice.one_in(3 * calm) {
                    ok(two.start(&certified))?;
                }
                if two.dice.one_in(4 * calm) {
                    let count = 2 + if two.dice.one_in(6) { two.pick(199) } else { two.pick(12) };
                    tip = two.pull(tip, count, view)?;
                    certified.push((view, tip, true));
                    continue;
                }
                if two.dice.one_in(2 * calm) {
                    tip = two.gap(tip, &mut view, &mut certified)?;
                    continue;
                }
                let parent = if two.dice.one_in(calm) { two.pick(two.tree.len()) } else { tip };
                let block = two.grow(parent);
                // A header out of order comes after its certificates or later still.
                let (late, after) = (two.dice.one_in(calm), two.dice.one_in(calm));
                if late {
                    two.late.push(block);
                } else if !after {
                    ok(two.header(block))?;
                }
                if !two.dice.one_in(calm) {
                    let commit = !two.dice.one_in(calm);
                    ok(two.prepared(view, block) && (!commit || two.commit(view, block, block)))?;
                    certified.push((view, block, commit));
                    tip = block;
                }
                if after && !late {
                    ok(two.header(block))?;
                }
                if two.dice.one_in(calm) {
                    // A branch at the tip or beside it, its top certified in round 1
                    // only, the header in the middle late.
                    let root = if two.dice.one_in(2) { tip } else { two.tree[tip].2 };
                    let low = two.grow(root);
                    let middle = two.grow(low);
                    let top = two.grow(middle);
                    two.late.push(middle);
                    view += 1;
                    ok(two.header(low) && two.header(top) && two.prepared(view, top))?;
                    certified.push((view, top, false));
                }
                while two.dice.one_in(2) && !two.late.is_empty() && two.dice.one_in(1 + calm / 4) {
                    let late = two.pick(two.late.len());
                    ok(two.header(two.late[late]))?;
                }
                if two.dice.one_in(calm) && !certified.is_empty() {
                    // An old one again, or of the other round.
                    let (view, block, _) = certified[two.pick(certified.len())];
                    ok(if two.dice.one_in(2) { two.prepared(view, block) } else { two.commit(view, block, block) })?;
                }
                if two.dice.one_in(2 * calm) {
                    let (view, block) = (1 + two.dice.below(view + 2), two.pick(two.tree.len()));
                    ok(if two.dice.one_in(2) { two.prepared(view, block) } else { two.commit(view, block, block) })?;
                }
                if two.dice.one_in(calm) {
                    ok(two.layer(tip))?;
                }
            }
            Some(())
        };
        play(&mut two);
        (two.from_base, two.found, two.long_pulls)
    }

    /// A comparison from the base answers as one of every certificate does, on
    /// trees with forks, late headers, certificates out of order, pulls, starts of
    /// every kind and the layer's answers. The seed of a tree is in the message of
    /// a failure.
    #[test]
    fn a_comparison_from_the_base_answers_as_one_of_everything() {
        let (mut from_base, mut found, mut long_pulls) = (0, 0, 0);
        for seed in 1..=2_000 {
            let calm = [3, 6, 12, 25, 50][seed as usize % 5];
            let (quick, conflict, long) = play_to_two(seed, 8 + seed as usize % 50, calm);
            from_base += quick;
            found += usize::from(conflict);
            long_pulls += long;
        }
        println!("{from_base} events after which a base stood, {found} conflicts found beside one, {long_pulls} long pulls");
        assert!(from_base > 15_000 && found > 500 && long_pulls > 20, "{from_base} {found} {long_pulls}");
    }

    /// A header a way of earlier views ended at opens the base again: it can show
    /// that a block certified before the base does not stand on a commit before
    /// that block.
    #[test]
    fn a_header_that_an_earlier_way_lacks_is_compared_past_the_base() {
        for beside in [false, true] {
            // Commits of heights 1 to 4 in views 1, 2, 5 and 6; block 9 of height
            // 4, certified in view 3, on 8, whose header comes last.
            let mut rule = CommittedHeadRule { active: true, genesis: far(0), ..Default::default() };
            rule.set_genesis();
            rule.note_link(far(9), 4, far(8));
            for (n, view) in [(1, 1), (2, 2), (3, 5), (4, 6)] {
                rule.note_link(far(n), n, far(n - 1));
                rule.note_commit(far(n), qc(view, far(n)));
                if n == 2 {
                    rule.judge_view(&qc(3, far(9)), false);
                }
            }
            assert_eq!(rule.base.as_ref().map(|base| base.view), Some(6));
            rule.note_link(far(8), 3, if beside { far(7) } else { far(2) });
            assert_eq!(rule.conflict().is_some(), beside);
        }
    }

    /// A base whose header is no longer kept shows nothing: an earlier commit
    /// whose header is here is compared again.
    #[test]
    fn a_base_without_its_header_is_none() {
        let mut rule = CommittedHeadRule { active: true, genesis: far(0), ..Default::default() };
        rule.set_genesis();
        for n in 1..=3 {
            rule.note_link(far(n), n, far(n - 1));
            rule.note_commit(far(n), qc(n, far(n)));
        }
        // Nor is a commit whose header never came the base.
        rule.note_commit(far(99), qc(4, far(99)));
        assert_eq!(rule.base.as_ref().map(|base| base.view), Some(3));
        // The way down ends at block 12, before a commit of an earlier view.
        rule.links.remove(&far(3));
        rule.links.remove(&far(1));
        // A later certificate beside block 2, three heights up.
        for (n, parent) in [(12, 1), (13, 12), (14, 13), (15, 14)] {
            rule.note_link(far(n), n - 10, far(parent));
        }
        rule.judge_view(&qc(5, far(15)), false);
        assert!(rule.conflict().is_some());
    }

    /// The headers that open the base again are bounded: past that everything is
    /// compared, and only what is still missing stays.
    #[test]
    fn the_headers_that_open_the_base_are_bounded() {
        let mut rule = CommittedHeadRule { active: true, genesis: far(0), ..Default::default() };
        rule.set_genesis();
        let mut full = 0;
        for n in 1..=200 {
            rule.note_link(far(n), n, far(n - 1));
            rule.note_commit(far(n), qc(2 * n, far(n)));
            // Certified, and its header never comes.
            rule.judge_view(&qc(2 * n + 1, far(1_000 + n)), false);
            let kept = rule.base.as_ref().map(|base| base.stops.len());
            assert!(kept.is_none_or(|kept| kept <= MAX_BASE_STOPS), "{kept:?}");
            full += usize::from(kept.is_none());
        }
        assert!(full > 0 && rule.conflict().is_none());
    }

    /// The base does not move over a header that is missing, whether its block is
    /// committed or not and also when the execution layer's chain holds the commits
    /// below it: a certificate for the block that their links end at, whose own
    /// header never comes, is compared with them.
    #[test]
    fn the_base_does_not_move_over_a_missing_header() {
        for committed in [false, true] {
            let mut rule = CommittedHeadRule { active: true, ..Default::default() };
            for n in 1..=7 {
                if n != 4 {
                    rule.note_link(far(n), n, far(n - 1));
                }
                if n != 4 || committed {
                    rule.note_commit(far(n), qc(n, far(n)));
                }
                for (hash, _) in rule.aside.clone() {
                    rule.settle_aside(hash, true);
                }
            }
            assert!(rule.aside.is_empty() && rule.conflict().is_none());
            let base = rule.base.as_ref().map(|base| base.view);
            rule.note_commit(far(0), qc(9, far(0)));
            assert!(rule.conflict().is_some(), "{committed}, the base {base:?}");
            assert_eq!(base, Some(3), "{committed}");
        }
    }

    /// The same past the bound of the certificates kept.
    #[test]
    #[cfg_attr(debug_assertions, ignore = "long: needs an optimised build")]
    fn a_comparison_from_the_base_answers_as_one_of_everything_past_the_bound() {
        let quick: usize = (1..=12).map(|seed| play_to_two(seed, 2 * MAX_VIEWS + 200, 100_000).0).sum();
        assert!(quick > 12 * MAX_VIEWS, "{quick}");
        for seed in 1..=60 {
            play_to_two(seed, 2 * MAX_VIEWS + 200, 400);
        }
    }

    /// The height the placed commit was stored with shows nothing by itself: the
    /// block beside it is compared once the header of the commit is here.
    #[test]
    fn a_stored_height_is_no_header() {
        let mut rule = CommittedHeadRule { active: true, genesis: h(0x01), ..Default::default() };
        rule.restore_placed(h(0x13), 3, qc(5, h(0x13)));
        rule.note_commit(h(0x13), qc(5, h(0x13)));
        rule.note_link(h(0x22), 2, h(0x11));
        rule.judge_view(&qc(9, h(0x22)), false);
        assert!(rule.conflict().is_none());
        rule.note_link(h(0x13), 3, h(0x12));
        assert!(rule.conflict().is_some());
    }

    /// The own header of the committed head is looked for where it is not here,
    /// though its height is known: a later commit beside it is found with it.
    #[test]
    fn the_header_of_the_committed_head_is_looked_for() {
        let mut rule = chain();
        rule.note_commit(h(0x13), qc(5, h(0x13)));
        rule.links.remove(&h(0x13));
        rule.links.remove(&h(0x22));
        rule.note_commit(h(0x23), qc(9, h(0x23)));
        assert!(rule.conflict().is_none());
        let (wanted, aside) = rule.missing_links(None, &HashMap::new());
        assert!(wanted.contains(&h(0x13)) || aside.contains(&h(0x13)), "{wanted:?} {aside:?}");
        rule.note_link(h(0x13), 3, h(0x12));
        assert!(rule.conflict().is_some());
        // The placed one, as a start restores it.
        let mut rule = CommittedHeadRule { active: true, ..Default::default() };
        rule.restore_placed(h(0x13), 3, qc(5, h(0x13)));
        assert_eq!(rule.missing_links(None, &HashMap::new()).1, [h(0x13)]);
    }

    /// Older commits whose header is missing are kept up to a bound of their own,
    /// the lowest and the highest among them; C and the placed one are no part
    /// of it, and one let go is still compared once its header is here.
    #[test]
    fn older_commits_without_a_header_have_a_smaller_bound() {
        let mut rule = chain();
        rule.note_commit(h(0x13), qc(1_000, h(0x13)));
        for view in 1..=200 {
            rule.note_commit(far(view), qc(view, far(view)));
        }
        let views: Vec<u64> = rule.aside.iter().map(|(_, qc)| qc.view).collect();
        assert_eq!(views.len(), MAX_OLD_ASIDE);
        assert!(views.contains(&1) && views.contains(&200));
        assert_eq!(rule.placed().map(|(hash, ..)| *hash), Some(h(0x13)));
        assert!(!views.contains(&100) && rule.conflict().is_none());
        rule.note_link(far(100), 2, h(0x11));
        assert!(rule.conflict().is_some());
    }

    /// What the rule costs in one view of a healthy run, the lists as full as such
    /// a run fills them: the header, the certificates of both rounds and the
    /// verdicts, about 7 us measured. Only an optimised build is timed.
    #[test]
    #[cfg_attr(debug_assertions, ignore = "timed: needs an optimised build")]
    fn a_healthy_view_is_cheap() {
        const BLOCKS: u64 = 5_000;
        let mut rule = CommittedHeadRule { active: true, genesis: far(0), ..Default::default() };
        rule.set_genesis();
        let parents = HashMap::new();
        let mut took: Vec<_> = (1..=BLOCKS)
            .map(|n| {
                let (block, qc) = (far(n), qc(n, far(n)));
                let start = std::time::Instant::now();
                rule.note_link(block, n, far(n - 1));
                assert_eq!(rule.verdict(block, far(0), &parents, B256::ZERO), ChVerdict::Allow);
                rule.judge_view(&qc, false);
                assert_eq!(rule.verdict(block, far(0), &parents, B256::ZERO), ChVerdict::Allow);
                rule.note_commit(block, qc);
                start.elapsed()
            })
            .skip(BLOCKS as usize - 1_000)
            .collect();
        assert_eq!((rule.by_view.len(), rule.placed().map(|(hash, ..)| *hash)), (MAX_VIEWS, Some(far(BLOCKS))));
        took.sort();
        println!("a view: median {:?}, p99 {:?}, the longest {:?}", took[500], took[990], took[999]);
        assert!(took[500] < std::time::Duration::from_micros(100), "{:?}", took[500]);
    }

    /// The upper end, which no healthy run comes near ([`a_healthy_view_is_cheap`]):
    /// every list full, 32 older commits without a header, 500 blocks certified
    /// above the last commit, a way of half of all links. There every certificate
    /// kept is compared at each event: 1.4 to 3.3 ms measured. Only an optimised
    /// build is timed, and the bound leaves room for a busy machine.
    #[test]
    #[cfg_attr(debug_assertions, ignore = "timed: needs an optimised build")]
    fn an_event_is_cheap_with_every_list_full() {
        let block = |n: u64| far(1_000_000 + n);
        let top = MAX_LINKS as u64;
        let mut rule = CommittedHeadRule { active: true, genesis: h(0x01), ..Default::default() };
        for n in 1..=top {
            rule.note_link(block(n), 1_000_000 + n, block(n - 1));
        }
        // The last commit, 500 blocks certified in round 1 above it, and older
        // commits without a header.
        rule.note_commit(block(top - 600), qc(2_000_000, block(top - 600)));
        for n in 0..500 {
            rule.judge_view(&qc(2_000_001 + n, block(top - 599 + n)), false);
        }
        for n in 0..MAX_VIEWS as u64 {
            rule.note_commit(far(n), qc(10 + n, far(n)));
        }
        assert!(rule.conflict().is_none());
        assert_eq!((rule.by_view.len(), rule.aside.len(), rule.links.len()), (MAX_VIEWS, MAX_OLD_ASIDE, MAX_LINKS));
        let time = |what: &str, rule: &mut CommittedHeadRule, event: &mut dyn FnMut(&mut CommittedHeadRule, u64)| {
            let mut took: Vec<_> = (0..200)
                .map(|n| {
                    let start = std::time::Instant::now();
                    event(rule, n);
                    start.elapsed()
                })
                .collect();
            took.sort();
            println!("{what}: median {:?}, the longest {:?}", took[100], took[199]);
            assert!(rule.conflict().is_none(), "{what}");
            assert!(took[100] < std::time::Duration::from_millis(10), "{what}: {:?}", took[100]);
        };
        time("an old commit", &mut rule, &mut |rule, n| rule.note_commit(far(5_000 + n), qc(1_100 + n, far(5_000 + n))));
        time("a round 1 certificate", &mut rule, &mut |rule, n| rule.judge_view(&qc(2_100_000 + n, block(top - 90)), false));
        time("a header above", &mut rule, &mut |rule, n| {
            rule.note_link(block(top + 1 + n), 1_000_001 + top + n, block(top + n));
        });
        time("a commit above", &mut rule, &mut |rule, n| {
            rule.note_commit(block(top + 1 + n), qc(2_200_000 + n, block(top + 1 + n)));
        });
        // A later commit far above, the way down from it read from the top: half
        // of all links are on it already.
        let far_top = 3_000_000;
        for at in far_top - MAX_LINKS as u64 / 2..=far_top {
            rule.note_link(block(at), 1_000_000 + at, block(at - 1));
        }
        rule.note_commit(block(far_top), qc(3_000_000, block(far_top)));
        time("a header at the lower end of a long way", &mut rule, &mut |rule, n| {
            let at = far_top - MAX_LINKS as u64 / 2 - 1 - n;
            rule.note_link(block(at), 1_000_000 + at, block(at - 1));
        });
    }

    /// The placed commit goes with the lowest view it was committed in, which the
    /// marker holds, whichever came first; its highest is C's certificate or kept
    /// by view.
    #[test]
    fn the_placed_commit_keeps_its_lowest_view_and_its_highest() {
        for views in [[5, 12], [12, 5]] {
            let mut rule = chain();
            views.iter().for_each(|view| rule.note_commit(h(0x12), qc(*view, h(0x12))));
            assert_eq!(rule.placed().map(|(_, _, qc)| qc.view), Some(5), "{views:?}");
            let verified = rule.verified(None, 0);
            let commits = verified.get(&h(0x12)).and_then(|block| block.commits).map(|(low, high)| (low.view, high.view));
            assert_eq!(commits, Some((5, 12)), "{views:?}");
        }
    }

    /// The certificates of a commit that waits outlive the bound on those kept by
    /// view.
    #[test]
    fn a_waiting_commits_certificates_are_not_pushed_out() {
        let mut rule = chain();
        rule.note_commit(h(0x99), qc(1, h(0x99)));
        rule.note_commit(h(0x99), qc(3, h(0x99)));
        for n in 0..MAX_VIEWS as u64 + 10 {
            rule.judge_view(&qc(100 + n, far(n)), false);
        }
        assert_eq!(rule.by_view.len(), MAX_VIEWS);
        let views: Vec<u64> = rule.by_view.keys().copied().take(3).collect();
        assert_eq!(views, [1, 3, 112]);
    }

    /// Also where every other one is of a commit that waits, the certificate of
    /// the highest view stays and the lowest goes.
    #[test]
    fn the_highest_certificate_is_never_pushed_out() {
        let mut rule = CommittedHeadRule { active: true, ..Default::default() };
        for n in 1..=MAX_VIEWS as u64 {
            rule.aside.push((far(n), qc(n, far(n))));
            rule.by_view.insert(n, (qc(n, far(n)), true));
        }
        rule.judge_view(&qc(5_000, h(0x99)), false);
        assert_eq!(rule.by_view.len(), MAX_VIEWS);
        assert_eq!(rule.by_view.first_key_value().map(|(view, _)| *view), Some(2));
        assert_eq!(rule.by_view.last_key_value().map(|(view, _)| *view), Some(5_000));
    }

    #[test]
    fn different_heights_on_one_chain_take_the_higher_and_never_halt() {
        let mut rule = chain();
        rule.note_commit(h(0x12), qc(5, h(0x12)));
        rule.note_commit(h(0x11), qc(3, h(0x11)));
        rule.note_commit(h(0x13), qc(7, h(0x13)));
        assert_eq!(rule.head(), CommittedHead::Known { hash: h(0x13), height: 3 });
        assert!(rule.conflict().is_none());
    }

    #[test]
    fn two_commits_neither_ancestor_of_the_other_are_a_conflict() {
        let mut rule = chain();
        rule.note_commit(h(0x12), qc(5, h(0x12)));
        rule.note_commit(h(0x23), qc(9, h(0x23)));
        let conflict = rule.conflict().expect("conflict");
        assert_eq!(conflict.head, (h(0x12), Some(2)));
        assert_eq!(conflict.other, (h(0x23), Some(3)));
        // Votes keep waiting; the head is not moved onto the other chain.
        assert_eq!(rule.head(), CommittedHead::Known { hash: h(0x12), height: 2 });
        assert!(matches!(rule.verdict(h(0x13), h(0x01), &HashMap::new(), B256::ZERO), ChVerdict::Wait(_)));
    }

    /// A verified commit whose header is not
    /// here is fetched and holds every vote that is not shown to extend it and
    /// the last placed commit; it counts once its height is known, joined or not.
    #[test]
    fn a_commit_without_its_header_holds_other_branches_and_counts_once_it_comes() {
        let none = HashMap::new();
        for before in [true, false] {
            let mut rule = CommittedHeadRule { active: true, ..Default::default() };
            rule.note_link(h(0x11), 1, h(0x01));
            if before {
                rule.note_commit(h(0x11), qc(3, h(0x11)));
            } else {
                rule.set_genesis();
            }
            rule.note_commit(h(0x13), qc(7, h(0x13)));
            assert_eq!(rule.pending_len(), 1);
            // A block that is not shown to extend it waits, one that is goes.
            rule.note_link(h(0x14), 4, h(0x13));
            rule.note_link(h(0x24), 4, h(0x23));
            assert_eq!(rule.verdict(h(0x11), h(0x01), &none, B256::ZERO), ChVerdict::Wait(UNMET_COMMIT));
            assert_eq!(rule.child_verdict(h(0x11), h(0x01), &none, B256::ZERO), ChVerdict::Wait(UNMET_COMMIT));
            assert_eq!(rule.verdict(h(0x24), h(0x01), &none, h(0x13)), ChVerdict::Wait(MISSING_COMMIT));
            assert_eq!(rule.verdict(h(0x24), h(0x01), &none, h(0x23)), ChVerdict::Wait(PASSED_OVER), "the lock's block is not shown on it");
            // Its own way down to the placed commit is not shown yet.
            let on_it = if before { ChVerdict::Wait(PASSED_OVER) } else { ChVerdict::Allow };
            assert_eq!(rule.verdict(h(0x14), h(0x01), &none, B256::ZERO), on_it);
            assert_eq!(rule.child_verdict(h(0x14), h(0x01), &none, B256::ZERO), on_it);
            assert_eq!(rule.child_verdict(h(0x13), h(0x01), &none, B256::ZERO), on_it, "its own child");
            assert_eq!(rule.missing_link(None, &none), Some(h(0x13)), "it is fetched");
            rule.note_link(h(0x13), 3, h(0x12));
            assert_eq!(rule.head(), CommittedHead::Known { hash: h(0x13), height: 3 }, "the higher counts");
            assert_eq!((rule.pending_len(), rule.aside.len()), (0, usize::from(before)));
            rule.note_link(h(0x12), 2, h(0x11));
            assert!(rule.conflict().is_none());
            assert_eq!(rule.aside.len(), 0);
            assert_eq!(rule.verdict(h(0x13), h(0x01), &none, B256::ZERO), ChVerdict::Allow);
        }
    }

    /// A head that only a later certificate covers holds no vote itself: the
    /// block that certificate names is a commit too, and holds them once noted.
    #[test]
    fn a_head_known_by_a_covering_certificate_holds_no_vote_itself() {
        let none = HashMap::new();
        let mut rule = chain();
        rule.note_commit(h(0x11), qc(3, h(0x11)));
        rule.note_link(h(0x15), 5, h(0x14));
        rule.note_link(h(0x16), 6, h(0x15));
        rule.note_commit(h(0x15), qc(9, h(0x16)));
        assert_eq!(rule.head(), CommittedHead::Known { hash: h(0x15), height: 5 });
        assert_eq!(rule.placed().map(|(hash, ..)| *hash), Some(h(0x11)), "a gap lies below it");
        assert_eq!(rule.child_verdict(h(0x16), h(0x01), &none, B256::ZERO), ChVerdict::Allow);
        rule.note_commit(h(0x16), qc(9, h(0x16)));
        assert_eq!(rule.child_verdict(h(0x16), h(0x01), &none, B256::ZERO), ChVerdict::Wait(PASSED_OVER));
    }

    /// The last placed commit may be one that a certificate only covers. The
    /// execution layer's chain shows a block above a gap on it all the same.
    #[test]
    fn a_row_shows_a_covered_commit_as_well() {
        let none = HashMap::new();
        let mut rule = chain();
        rule.note_commit(h(0x11), qc(3, h(0x11)));
        rule.note_commit(h(0x12), qc(5, h(0x19)));
        // The later commit's own header is not here, its child's is.
        rule.note_commit(h(0x15), qc(9, h(0x15)));
        rule.note_link(h(0x16), 6, h(0x15));
        assert_eq!(rule.placed().map(|(hash, ..)| *hash), Some(h(0x12)));
        assert_eq!(rule.verdict(h(0x16), h(0x01), &none, B256::ZERO), ChVerdict::Wait(PASSED_OVER));
        assert_eq!(rule.held_by(h(0x16), &none), vec![(h(0x12), Some(2))]);
        rule.join_rows(h(0x16), h(0x12));
        assert_eq!(rule.verdict(h(0x16), h(0x01), &none, B256::ZERO), ChVerdict::Allow);
        assert_eq!(rule.placed().map(|(hash, ..)| *hash), Some(h(0x12)), "only the headers place the later one");
    }

    /// What a commit has to show against the lock before it ends
    /// the wait of a start without one.
    #[test]
    fn the_first_commit_after_a_start_without_one_agrees_with_the_lock() {
        let none = HashMap::new();
        let known = |hash, height| CommittedHead::Known { hash, height };
        // The lock: view 8 on a3.
        for (what, commit, height, view, verified, head, conflict) in [
            ("above the lock's view", 0x22, 2, 9, true, known(h(0x22), 2), false),
            ("the lock's block and view", 0x13, 3, 8, true, known(h(0x13), 3), false),
            ("the lock descends from it", 0x11, 1, 2, true, known(h(0x11), 1), false),
            ("another block of the lock's view", 0x23, 3, 8, true, CommittedHead::Unavailable, true),
            ("a lower one on another chain", 0x22, 2, 5, true, CommittedHead::Unavailable, true),
            ("the same, the lock not verified", 0x22, 2, 5, false, CommittedHead::Unavailable, false),
        ] {
            let mut rule = chain();
            rule.wait_lock = Some(Box::new((qc(8, h(0x13)), verified)));
            rule.note_commit(h(commit), qc(view, h(commit)));
            assert_eq!(rule.head(), head, "{what}");
            assert_eq!(rule.conflict().is_some(), conflict, "{what}");
            assert_eq!(rule.verdict(h(0x13), h(0x01), &none, B256::ZERO) == ChVerdict::Allow, height != 2 && !conflict, "{what}");
        }
        // Headers missing: the lock's chain is what is fetched, no alarm.
        let mut rule = CommittedHeadRule { active: true, ..Default::default() };
        rule.wait_lock = Some(Box::new((qc(8, h(0x13)), true)));
        rule.note_link(h(0x11), 1, h(0x01));
        rule.note_commit(h(0x11), qc(2, h(0x11)));
        for (missing, height, parent) in [(0x13, 3, 0x12), (0x12, 2, 0x11)] {
            assert_eq!(rule.head(), CommittedHead::Unavailable);
            assert!(rule.conflict().is_none());
            assert_eq!(rule.missing_link(None, &none), Some(h(missing)));
            rule.note_link(h(missing), height, h(parent));
        }
        assert_eq!(rule.head(), known(h(0x11), 1));
    }

    fn far(n: u64) -> B256 {
        B256::from(alloy_primitives::U256::from(1_000_000 + n))
    }

    /// A pulled block becomes C with its anchor's certificate, whose view is
    /// that of a block above it: a verified commit between the two is not a
    /// lower one, with its header here or not, and is not forgotten.
    #[test]
    fn a_commit_above_a_pulled_head_is_not_taken_for_a_lower_one() {
        let none = HashMap::new();
        for header_first in [true, false] {
            let mut rule = CommittedHeadRule { active: true, ..Default::default() };
            let block = |n: u64| if n == 0 { h(0x01) } else { far(n) };
            rule.note_link(block(1), 1, block(0));
            rule.note_commit(block(1), qc(2, block(1)));
            if header_first {
                rule.note_link(block(200), 200, block(199));
            }
            rule.note_commit(block(200), qc(300, block(200)));
            // A pull anchored at block 400 (view 400) stops after 3.
            for n in [2, 3] {
                rule.note_link(block(n), n, block(n - 1));
                rule.note_commit(block(n), qc(400, block(400)));
            }
            rule.note_link(h(0x44), 4, block(3));
            assert!(matches!(rule.verdict(h(0x44), block(0), &none, B256::ZERO), ChVerdict::Wait(_)), "header first {header_first}");
            assert!(matches!(rule.child_verdict(block(3), block(0), &none, B256::ZERO), ChVerdict::Wait(_)));
            let is_head = rule.head() == CommittedHead::Known { hash: block(200), height: 200 };
            assert!(is_head || rule.pending_commits() == [(block(200), None)], "still waiting for its link, or C itself");
            for n in 4..=200 {
                rule.note_link(block(n), n, block(n - 1));
            }
            assert_eq!(rule.head(), CommittedHead::Known { hash: block(200), height: 200 });
            assert_eq!((rule.pending_len(), rule.aside.len()), (0, 0));
            assert!(matches!(rule.verdict(h(0x44), block(0), &none, B256::ZERO), ChVerdict::Refuse(_)));
        }
    }

    /// A pulled head gets its own certificate from its Decide: the marker
    /// needs it, and views compare again.
    #[test]
    fn the_heads_own_certificate_replaces_its_anchors() {
        let mut rule = chain();
        rule.note_commit(h(0x12), qc(9, h(0x13)));
        assert_eq!(rule.head(), CommittedHead::Known { hash: h(0x12), height: 2 });
        rule.note_commit(h(0x12), qc(5, h(0x12)));
        assert_eq!(rule.head_qc().map(|qc| (qc.view, qc.block_hash)), Some((5, h(0x12))));
        rule.note_commit(h(0x12), qc(9, h(0x13)));
        assert_eq!(rule.head_qc().map(|qc| qc.view), Some(5), "and stays");
    }

    /// More verified commits without a header than are kept pending: none is
    /// forgotten, and one of them on another chain is still the conflict.
    #[test]
    fn a_commit_past_the_bound_is_set_aside_not_forgotten() {
        let mut rule = chain();
        rule.note_commit(h(0x22), qc(3, h(0x22)));
        for n in 0..=MAX_PENDING as u64 {
            rule.note_commit(far(n), qc(100 + n, far(n)));
        }
        assert_eq!((rule.pending_len(), rule.aside.len()), (MAX_PENDING, 1));
        rule.note_link(far(0), 2, h(0x11));
        assert!(rule.conflict().is_some());
    }

    /// The list of those set aside is bounded; its lowest and highest stay.
    #[test]
    fn the_commits_set_aside_are_bounded_and_keep_both_ends() {
        let mut rule = chain();
        for view in [500, 1].into_iter().chain(2..500).chain(501..1_100) {
            rule.set_aside(far(view), qc(view, far(view)));
        }
        let views: Vec<u64> = rule.aside.iter().map(|(_, qc)| qc.view).collect();
        assert_eq!(views.len(), MAX_ASIDE);
        assert!(views.contains(&1) && views.contains(&1_099));
    }

    /// Two verified commits wait: X at 200, Y at 210. Votes are held against
    /// Y; X is looked for at its height once Y's chain is linked: there, both
    /// are done, another block there is the alarm.
    #[test]
    fn the_lower_of_two_waiting_commits_is_looked_for_on_the_higher_ones_chain() {
        let none = HashMap::new();
        for on_chain in [true, false] {
            for headers_first in [true, false] {
                let what = format!("X on Y's chain {on_chain}, headers first {headers_first}");
                let mut rule = CommittedHeadRule { active: true, ..Default::default() };
                let block = |n: u64| if n == 0 { h(0x01) } else { far(n) };
                let x = if on_chain { block(200) } else { h(0x99) };
                rule.note_link(block(1), 1, block(0));
                rule.note_link(h(0x44), 2, block(1));
                rule.note_commit(block(1), qc(2, block(1)));
                if headers_first {
                    rule.note_link(x, 200, block(199));
                    rule.note_link(block(210), 210, block(209));
                }
                rule.note_commit(x, qc(300, x));
                rule.note_commit(block(210), qc(310, block(210)));
                assert!(matches!(rule.verdict(h(0x44), block(0), &none, B256::ZERO), ChVerdict::Wait(_)), "{what}");
                rule.note_link(block(210), 210, block(209));
                assert_eq!(rule.head(), CommittedHead::Known { hash: block(210), height: 210 }, "{what}");
                assert!(rule.aside.iter().any(|(hash, _)| *hash == x), "{what}: X is not forgotten");
                if !headers_first {
                    assert_eq!(rule.missing_link(None, &none), Some(x), "its header is fetched");
                    rule.note_link(x, 200, block(199));
                }
                for n in (2..210).rev() {
                    rule.note_link(block(n), n, block(n - 1));
                }
                assert_eq!(rule.conflict().is_some(), !on_chain, "{what}");
                assert_eq!((rule.pending_len(), rule.aside.len()), (0, 0), "{what}");
                rule.note_link(h(0x45), 211, block(210));
                assert_eq!(rule.verdict(h(0x45), block(0), &none, B256::ZERO) == ChVerdict::Allow, on_chain, "{what}");
            }
        }
    }

    /// Two commits on different chains stop a proposal like a vote.
    #[test]
    fn a_conflict_stops_a_child_too() {
        let none = HashMap::new();
        let mut rule = chain();
        rule.note_commit(h(0x12), qc(5, h(0x12)));
        assert_eq!(rule.child_verdict(h(0x12), h(0x01), &none, B256::ZERO), ChVerdict::Allow);
        rule.note_commit(h(0x22), qc(9, h(0x22)));
        assert!(rule.conflict().is_some());
        rule.pending.clear();
        assert!(matches!(rule.child_verdict(h(0x12), h(0x01), &none, B256::ZERO), ChVerdict::Wait(_)));
    }

    /// The highest verified commit is C. A lower one it cannot be joined to
    /// leaves nothing pending. It holds the votes on C where it came first,
    /// waiting for its header or placed, and none where C was placed first.
    #[test]
    fn a_lower_commit_holds_the_votes_until_the_higher_one_is_shown_on_it() {
        let none = HashMap::new();
        let (low, high) = (far(1), far(5_000));
        for high_first in [true, false] {
            for low_link in [true, false] {
                let mut rule = CommittedHeadRule { active: true, ..Default::default() };
                if low_link {
                    rule.note_link(low, 1, h(0x01));
                }
                rule.note_link(high, 5_000, far(4_999));
                rule.note_link(far(5_001), 5_001, high);
                let mut sources = [(low, qc(2, low)), (high, qc(5_100, high))];
                if high_first {
                    sources.reverse();
                }
                for (hash, qc) in sources {
                    rule.note_commit(hash, qc);
                }
                assert_eq!(rule.head(), CommittedHead::Known { hash: high, height: 5_000 });
                assert_eq!(rule.head_qc().map(|qc| qc.view), Some(5_100));
                assert_eq!((rule.pending_len(), rule.aside.len()), (0, 1));
                let expected = if !high_first { ChVerdict::Wait(PASSED_OVER) } else { ChVerdict::Allow };
                assert_eq!(rule.verdict(far(5_001), h(0x01), &none, B256::ZERO), expected);
                assert_eq!(rule.child_verdict(far(5_001), h(0x01), &none, B256::ZERO), expected);
                assert!(rule.conflict().is_none());
                // The next commit is placed: the old gap is no part of it.
                rule.note_commit(far(5_001), qc(5_101, far(5_001)));
                assert_eq!(rule.head(), CommittedHead::Known { hash: far(5_001), height: 5_001 });
            }
        }
    }

    /// A lower source set aside is still recognised on another chain when
    /// the links between arrive; on C's own chain it goes quietly.
    #[test]
    fn a_source_set_aside_is_the_conflict_once_it_is_seen_on_another_chain() {
        let none = HashMap::new();
        for (low, conflicts) in [(0x22, true), (0x12, false)] {
            let mut rule = CommittedHeadRule { active: true, ..Default::default() };
            rule.note_link(h(low), 2, h(0x11));
            rule.note_commit(h(low), qc(2, h(low)));
            rule.note_commit(h(0x14), qc(9, h(0x14)));
            assert_eq!(rule.missing_link(None, &none), Some(h(0x14)));
            rule.note_link(h(0x14), 4, h(0x13));
            assert_eq!(rule.head(), CommittedHead::Known { hash: h(0x14), height: 4 });
            assert_eq!((rule.pending_len(), rule.aside.len()), (0, 1));
            assert_eq!(rule.verdict(h(0x14), h(0x01), &none, B256::ZERO), ChVerdict::Wait(PASSED_OVER));
            rule.note_link(h(0x13), 3, h(0x12));
            assert_eq!(rule.conflict().is_some(), conflicts, "{low:#x}");
            assert_eq!(rule.aside.len(), 0);
            assert_eq!(matches!(rule.verdict(h(0x14), h(0x01), &none, B256::ZERO), ChVerdict::Wait(_)), conflicts);
        }
    }

    #[test]
    fn a_walk_past_the_bound_waits() {
        let mut rule = CommittedHeadRule { active: true, ..Default::default() };
        let mut parent = h(0x01);
        let mut hashes = Vec::new();
        for n in 1..=(VOTE_WALK_BOUND + 3) {
            let hash = B256::from(alloy_primitives::U256::from(1_000_000 + n));
            rule.note_link(hash, n, parent);
            hashes.push(hash);
            parent = hash;
        }
        rule.note_commit(hashes[0], qc(2, hashes[0]));
        let far = *hashes.last().expect("chain");
        assert!(matches!(rule.verdict(far, h(0x01), &HashMap::new(), B256::ZERO), ChVerdict::Wait(_)));
        assert_eq!(rule.verdict(hashes[5], h(0x01), &HashMap::new(), B256::ZERO), ChVerdict::Allow);
    }

    #[test]
    fn a_sibling_above_the_committed_height_is_refused_by_ancestry() {
        // True negative control: b3 (0x23) is ABOVE C's height (2) and is
        // refused because its ancestor at height 2 is b2, not because of
        // its height.
        let mut rule = chain();
        rule.note_commit(h(0x12), qc(5, h(0x12)));
        assert!(matches!(rule.verdict(h(0x23), h(0x01), &HashMap::new(), B256::ZERO), ChVerdict::Refuse(_)));
        assert_eq!(rule.verdict(h(0x13), h(0x01), &HashMap::new(), B256::ZERO), ChVerdict::Allow);
        // At or below C's height: only C's chain.
        assert_eq!(rule.verdict(h(0x11), h(0x01), &HashMap::new(), B256::ZERO), ChVerdict::Allow);
        assert!(matches!(rule.verdict(h(0x22), h(0x01), &HashMap::new(), B256::ZERO), ChVerdict::Refuse(_)));
        // The leader's build: on C or above it only.
        assert_eq!(rule.child_verdict(h(0x12), h(0x01), &HashMap::new(), B256::ZERO), ChVerdict::Allow);
        assert!(matches!(rule.child_verdict(h(0x11), h(0x01), &HashMap::new(), B256::ZERO), ChVerdict::Refuse(_)));
        assert!(matches!(rule.child_verdict(B256::ZERO, h(0x01), &HashMap::new(), B256::ZERO), ChVerdict::Refuse(_)));
    }

    #[test]
    fn unavailable_never_allows_and_the_first_commit_moves_c_off_genesis() {
        let mut rule = chain();
        assert!(matches!(rule.verdict(h(0x11), h(0x01), &HashMap::new(), B256::ZERO), ChVerdict::Wait(_)));
        assert!(matches!(rule.child_verdict(B256::ZERO, h(0x01), &HashMap::new(), B256::ZERO), ChVerdict::Wait(_)));
        rule.set_genesis();
        assert_eq!(rule.verdict(h(0x11), h(0x01), &HashMap::new(), B256::ZERO), ChVerdict::Allow);
        assert_eq!(rule.child_verdict(B256::ZERO, h(0x01), &HashMap::new(), B256::ZERO), ChVerdict::Allow);
        rule.note_commit(h(0x12), qc(2, h(0x12)));
        assert_eq!(rule.head(), CommittedHead::Known { hash: h(0x12), height: 2 });
        assert_eq!(rule.verdict(h(0x13), h(0x01), &HashMap::new(), B256::ZERO), ChVerdict::Allow);
        assert!(matches!(rule.verdict(h(0x23), h(0x01), &HashMap::new(), B256::ZERO), ChVerdict::Refuse(_)));
    }

    /// With no commit yet the genesis block is the commit.
    /// Any block whose chain leads down to it is voted for and built on; a
    /// chain that reaches height 0 on another hash is refused.
    #[test]
    fn genesis_is_a_commit_of_height_zero() {
        let mut rule = chain();
        rule.set_genesis();
        let none = HashMap::new();
        for block in [0x11, 0x12, 0x13, 0x23] {
            assert_eq!(rule.verdict(h(block), h(0x01), &none, B256::ZERO), ChVerdict::Allow, "{block:#x}");
            assert_eq!(rule.child_verdict(h(block), h(0x01), &none, B256::ZERO), ChVerdict::Allow, "a child of {block:#x}");
        }
        // The same chain under another genesis block.
        for block in [0x11, 0x12, 0x13] {
            assert!(matches!(rule.verdict(h(block), h(0x02), &none, B256::ZERO), ChVerdict::Refuse(_)), "{block:#x}");
            assert!(matches!(rule.child_verdict(h(block), h(0x02), &none, B256::ZERO), ChVerdict::Refuse(_)), "a child of {block:#x}");
        }
        // The genesis block itself not known: neither.
        assert!(matches!(rule.verdict(h(0x12), B256::ZERO, &none, B256::ZERO), ChVerdict::Wait(_)));
        assert!(matches!(rule.child_verdict(h(0x11), B256::ZERO, &none, B256::ZERO), ChVerdict::Wait(_)));
    }

    /// A link missing on the way to genesis: wait, and name what is missing
    /// so that the service fetches it; past the walk's bound: wait.
    #[test]
    fn a_gap_above_genesis_waits_and_names_the_missing_block() {
        let none = HashMap::new();
        let mut rule = CommittedHeadRule { active: true, ..Default::default() };
        rule.note_link(h(0x13), 3, h(0x12));
        rule.set_genesis();
        assert!(matches!(rule.verdict(h(0x13), h(0x01), &none, B256::ZERO), ChVerdict::Wait(_)));
        assert!(matches!(rule.child_verdict(h(0x13), h(0x01), &none, B256::ZERO), ChVerdict::Wait(_)));
        assert_eq!(rule.missing_link(Some(h(0x13)), &none), Some(h(0x12)));
        rule.note_link(h(0x12), 2, h(0x11));
        assert_eq!(rule.missing_link(Some(h(0x13)), &none), Some(h(0x11)));
        rule.note_link(h(0x11), 1, h(0x01));
        assert_eq!(rule.missing_link(Some(h(0x13)), &none), None);
        assert_eq!(rule.verdict(h(0x13), h(0x01), &none, B256::ZERO), ChVerdict::Allow);

        let mut rule = CommittedHeadRule { active: true, ..Default::default() };
        let mut parent = h(0x01);
        for n in 1..=(VOTE_WALK_BOUND + 1) {
            let hash = B256::from(alloy_primitives::U256::from(1_000_000 + n));
            rule.note_link(hash, n, parent);
            parent = hash;
        }
        rule.set_genesis();
        assert!(matches!(rule.verdict(parent, h(0x01), &none, B256::ZERO), ChVerdict::Wait(_)));
        let below = B256::from(alloy_primitives::U256::from(1_000_000 + VOTE_WALK_BOUND));
        assert_eq!(rule.verdict(below, h(0x01), &none, B256::ZERO), ChVerdict::Allow);
    }

    #[test]
    fn a_failed_marker_write_makes_every_verdict_wait() {
        let mut rule = chain();
        rule.note_commit(h(0x12), qc(5, h(0x12)));
        rule.write_blocked = true;
        assert!(matches!(rule.verdict(h(0x13), h(0x01), &HashMap::new(), B256::ZERO), ChVerdict::Wait(_)));
        assert!(matches!(rule.child_verdict(h(0x12), h(0x01), &HashMap::new(), B256::ZERO), ChVerdict::Wait(_)));
        rule.write_blocked = false;
        assert_eq!(rule.verdict(h(0x13), h(0x01), &HashMap::new(), B256::ZERO), ChVerdict::Allow);
    }
}
