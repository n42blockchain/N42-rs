// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The service's half of the committed-head vote rule (Profile 1;
//! `n42_h2_consensus::protocol::committed_head`): it owns the sources of
//! C, hands the engine only verified commits and hash-checked header links,
//! writes the marker at the commit step, and halts on a proven conflict.
//!
//! Sources of C, each a `CommitQC` verified in full on the commit domain
//! against the set of its exact view (`verify_commit_qc_strict`):
//! - the engine's own commit (in memory), written to
//!   `<datadir>/committed-head.bin` here before the checkpoint;
//! - at start: that marker, the checkpoint's `last_committed_qc`, the CP1
//!   anchor the node was seeded from (with its hash-chained headers);
//! - at start: the first `CommitQC` in the headers of the execution layer's
//!   chain, from its head down (the block it certifies, reached by
//!   hash-checked parent links; the head itself is only the transport); the
//!   layer can be far above the files, and is asked again until it answers;
//! - at start: the lock when it is a `CommitQC`, and the one in the header of
//!   the lock's block;
//! - while pulling: a block authenticated below a verified sync anchor.
//!
//! The highest source is C; a lower one never makes a vote wait, and one on
//! another chain is a conflict.
//!
//! C = genesis when nothing is committed yet: on a truly empty store (no
//! marker, no checkpoint view, no vote, no anchor) whose execution layer is
//! at block 0, and on a restart before the first commit, when the vote
//! record is intact and names no commit, there is no marker and no anchor,
//! and the execution layer's head is genesis or its chain leads down to it
//! with no QC in any header ([`StartRecord`]). Never when the key may have
//! signed more than the directory shows ([`StartRecord::at_start`]). A file that is missing or
//! cannot be read never makes it genesis: with no verified source C is
//! unavailable and every endorsement waits.
//! Different heights on one chain are normal; two verified commits where
//! neither is an ancestor of the other are a conflict and halt
//! (`fork-evidence.json`, then `safety-halt.json`, first); an undecidable relation waits.
//!
//! A commit is carried out (marker, header QC, forkchoice, height served and
//! advertised, `Committed` event) once its block is shown to stand on the
//! placed commit ([`H2Service::hold_commit`]); on every road, a restart
//! included. On another chain it is evidence for the halt and moves nothing.
//!
//! Exactly two marker writers: [`H2Service::commit_committed_head`] and
//! `n42-init-snapshot` (a verified bundle anchor). Start-up only reads.

use alloy_primitives::B256;
use n42_h2_consensus::committed_head_marker::{self, Marker};
use n42_h2_consensus::first_commit_file::{self, FirstCommitRecord};
use n42_h2_consensus::{CommittedHead, ComparedCommit};
use n42_h2_execution::ExecutionLayer;
use n42_h2_primitives::consensus::QuorumCertificate;
use tracing::{debug, error, info, warn};

use super::{report_engine_error, H2Service, Header};
use crate::persistence::FloorStart;
use crate::sync_safety::{Certified, HaltKind, Origin, SyncHalt};

/// Verified commits held until their headers place them.
const MAX_HELD_COMMITS: usize = 16;

/// How often commits given up of too many that wait are counted in the log.
const LOST_EVERY: std::time::Duration = std::time::Duration::from_secs(60);

/// Why a pulled block is not made the execution layer's head.
pub(super) const NOT_ON_PLACED_CHAIN: &str = "the block is not shown to stand on this node's committed chain";

/// How far start-up walks the execution layer's parent links (from a
/// source down to a lower one, or from the head to the block its QC
/// certifies).
const START_WALK: u64 = 1280;

/// How often the execution layer is asked where a commit stands that links do
/// not join, and a member without a committed head looks for one.
const LOOK_EVERY: std::time::Duration = std::time::Duration::from_secs(1);

/// How often such a member asks its peers for their highest commit.
const ASK_PEERS_EVERY: std::time::Duration = std::time::Duration::from_secs(10);

/// How long an answer of the execution layer about its chain is waited for at
/// first; a quarter of the view timeout where that is shorter. Twice as long
/// after each question cut off, up to the cap: what came before the cut stays,
/// and the next one goes on from there, so that a slow layer answers in the end.
const LAYER_ANSWER_LIMIT: std::time::Duration = std::time::Duration::from_secs(1);
const LAYER_ANSWER_CAP: std::time::Duration = std::time::Duration::from_secs(if cfg!(test) { 1 } else { 8 });
/// The most links one question to the layer carries.
const LAYER_LINKS: usize = 16_384;
/// The most headers one answer of the layer brings: as many as a look takes.
const LAYER_HEADERS: usize = 64;

/// How long this loop waits for one answer of the execution layer in the looks
/// below, and how long it goes without them after one that did not come. The
/// two that read headers one after the other and go on from the last one the
/// next time ([`H2Service::fill_committed_head_links`],
/// [`H2Service::read_headers_down`]) take no longer than that in all.
const LOOK_LIMIT: std::time::Duration = std::time::Duration::from_millis(250);
const LOOK_PAUSE: std::time::Duration = std::time::Duration::from_secs(5);

/// Until when the execution layer is not asked, after an answer that did not
/// come in time.
type Pace = std::sync::Arc<std::sync::Mutex<Option<std::time::Instant>>>;

/// The execution layer as the rule reads it: headers only, and what does not
/// come is as what is not there. With a `pace` no answer is waited for longer
/// than [`LOOK_LIMIT`].
pub(super) struct Layer<E> {
    pub(super) el: std::sync::Arc<E>,
    pub(super) pace: Option<Pace>,
}

impl<E: ExecutionLayer> Layer<E> {
    async fn ask<T>(&self, answer: impl std::future::Future<Output = Result<T, n42_h2_execution::ElError>>) -> Option<T> {
        let Some(pace) = &self.pace else { return answer.await.ok() };
        let until = || pace.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if until().is_some_and(|until| std::time::Instant::now() < until) {
            return None;
        }
        if let Ok(answer) = tokio::time::timeout(LOOK_LIMIT, answer).await {
            return answer.ok();
        }
        debug!(target: "n42.h2.node", "the execution layer did not answer about its chain in time; it is not asked for a while");
        *until() = Some(std::time::Instant::now() + LOOK_PAUSE);
        None
    }

    /// The header of `hash`, when the layer's block hashes to it.
    async fn header(&self, hash: B256) -> Option<Header> {
        self.ask(self.el.header_by_hash(hash)).await.flatten().filter(|header| header.hash_slow() == hash)
    }

    /// The layer's own head.
    async fn latest(&self) -> Option<(u64, B256)> {
        let number = self.ask(self.el.latest_block_number()).await.flatten()?;
        Some((number, self.row(number).await?.0))
    }

    /// The hash and parent of the block the layer's chain has at `number`.
    async fn row(&self, number: u64) -> Option<(B256, B256)> {
        let header = self.ask(self.el.header_by_number(number)).await.flatten()?;
        (header.number == number).then(|| (header.hash_slow(), header.parent_hash))
    }

    /// Whether the layer's chain has `hash` at `number`: what it serves by
    /// number, not only by hash.
    pub(super) async fn canonical(&self, number: u64, hash: B256) -> bool {
        self.row(number).await.is_some_and(|(at, _)| at == hash)
    }

    /// Whether the layer's chain holds `top` and `low` (each a hash and its
    /// height): `None` when it does not hold `top` or cannot say.
    /// `top` is compared by hash before `low` is read, between its two reads
    /// and after the last one: when the layer's chain has another block at
    /// either height in between, the rows say nothing. For a commit set
    /// aside, `top` is the committed head itself; for the first commit after
    /// a start, a block of the lock's chain. That commit and the lock stay
    /// compared by the headers between them, whatever the rows said.
    pub(super) async fn joins(&self, low: (B256, u64), top: (B256, u64)) -> Option<bool> {
        let (upper, parent) = self.row(top.1).await?;
        if upper != top.0 {
            return None;
        }
        let (row, _) = self.row(low.1).await?;
        // Alternating chains can repeat both rows. Check short gaps by
        // their parent hashes, with at most one more header read.
        match top.1.checked_sub(low.1) {
            Some(0) if row != upper => return None,
            Some(1) if row != parent => return None,
            // A sparse restart may have only the two endpoint rows.
            Some(2) if self.row(top.1 - 1).await.is_some_and(|middle| middle != (parent, row)) => return None,
            _ => {}
        }
        let stands = self.canonical(top.1, top.0).await && self.canonical(low.1, row).await && self.canonical(top.1, top.0).await;
        stands.then_some(row == low.0)
    }

    /// The highest of `links` (a chain from the top down, each with its height)
    /// that the layer's chain holds. It holds whatever is below that one too, so
    /// a few requests find it. `found`: the highest one found by now.
    async fn highest_held(&self, links: &[(B256, u64)], found: &mut Option<(B256, u64)>) -> Option<(B256, u64)> {
        let last = links.len().checked_sub(1)?;
        if self.canonical(links[0].1, links[0].0).await {
            *found = Some(links[0]);
            return Some(links[0]);
        }
        if !self.canonical(links[last].1, links[last].0).await {
            return None;
        }
        *found = Some(links[last]);
        let (mut above, mut held) = (0, last);
        while held - above > 1 {
            let middle = above + (held - above) / 2;
            if self.canonical(links[middle].1, links[middle].0).await {
                held = middle;
                *found = Some(links[held]);
            } else {
                above = middle;
            }
        }
        Some(links[held])
    }
}

/// What the execution layer is asked: which of `commits` it holds below
/// `block`. `links`: the blocks from there down whose headers are here, each
/// with its height; `below` is the one under them.
struct LayerQuestion {
    block: B256,
    commits: Vec<(B256, Option<u64>)>,
    links: Vec<(B256, u64)>,
    below: B256,
    /// The block the question before this one, cut off, found on the layer's
    /// chain: it is looked for from there and not anew.
    found: Option<(B256, u64)>,
}

/// Headers that were not here, and each commit the layer's chain holds below a
/// block of the question's links or of these headers. Each stands alone, so
/// one that was cut off (`whole` is not set) brings what came by then.
#[derive(Debug, Default)]
pub(super) struct LayerAnswer {
    headers: Vec<(B256, Header)>,
    rows: Vec<(B256, B256)>,
    found: Option<(B256, u64)>,
    whole: bool,
}

/// The question that is open. Dropped, its task ends.
#[derive(Debug)]
pub(super) struct LayerAsked {
    block: B256,
    commits: Vec<B256>,
    /// The lowest block of the question's links; the headers of the answer are
    /// those below it.
    low: B256,
    pub(super) task: tokio::task::JoinHandle<Option<LayerAnswer>>,
}

impl Drop for LayerAsked {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl LayerQuestion {
    /// The layer's chain by number answers for a gap of any length. A block it
    /// has executed is on that chain, and served, only once its head was moved
    /// there: where the lowest link is not, the headers below it are read by
    /// hash down to one that is.
    async fn ask<E: ExecutionLayer>(self, el: std::sync::Arc<E>, answer: &mut LayerAnswer) {
        let layer = Layer { el, pace: None };
        let mut top = None;
        if let Some((hash, height)) = self.found.filter(|found| self.links.contains(found))
            && layer.canonical(height, hash).await
        {
            top = self.found;
            answer.found = top;
        }
        if top.is_none() {
            top = layer.highest_held(&self.links, &mut answer.found).await;
        }
        let mut below = self.below;
        while top.is_none() && answer.headers.len() < LAYER_HEADERS && !self.commits.iter().any(|(hash, height)| *hash == below && height.is_some()) {
            let Some(header) = layer.header(below).await else { break };
            let (hash, number) = (below, header.number);
            below = header.parent_hash;
            answer.headers.push((hash, header));
            top = layer.canonical(number, hash).await.then_some((hash, number));
            answer.found = top;
        }
        for (commit, height) in &self.commits {
            let known = height.or_else(|| answer.headers.iter().find(|(hash, _)| hash == commit).map(|(_, header)| header.number));
            let height = match known {
                Some(height) => height,
                None => {
                    let Some(header) = layer.header(*commit).await else { continue };
                    let height = header.number;
                    answer.headers.push((*commit, header));
                    height
                }
            };
            if let Some(top) = top.filter(|(_, at)| *at >= height)
                && layer.joins((*commit, height), top).await == Some(true)
            {
                answer.rows.push((top.0, *commit));
            }
        }
        answer.whole = true;
    }
}

/// What the consensus directory held at start, for the committed head: set by
/// whoever restored it ([`H2Service::with_start_record`]). The default (no
/// record, no anchor file) is a node that never ran.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct StartRecord {
    /// A vote record was there and was restored whole (a damaged one refuses
    /// the start). It says nothing of a checkpoint that is missing beside it
    /// (first written with a commit, so "lost" and "never written" look alike:
    /// the lock in the record still binds).
    pub intact: bool,
    /// This key may have signed more than the directory shows: genesis is not
    /// taken as the committed head, whatever else the start finds.
    pub lost: bool,
    /// An anchor file was there, usable or not.
    pub anchor_file: bool,
}

impl StartRecord {
    /// What a start found: `floor` as decided from the disk and the operator's
    /// flag, `journal` when a vote record was restored, `stored` when the
    /// member keeps a consensus directory, `anchor_file` as in the field.
    ///
    /// | `floor` | the record |
    /// |---|---|
    /// | none | whole: it needs no floor |
    /// | 0 | whole, or new: the operator says that the key never signed |
    /// | above 0 | may be lost: a floor covers votes no record here shows |
    /// | abstaining | may be lost: there was no record and no floor |
    /// | abstaining under a given floor, or for a handed lock | may be lost, as above 0 |
    /// | abstaining after a loss | lost |
    ///
    /// Without a directory nothing is known to be lost, and nothing is whole.
    pub const fn at_start(floor: FloorStart, journal: bool, stored: bool, anchor_file: bool) -> Self {
        let lost = stored
            && match floor {
                FloorStart::None | FloorStart::Floor(0) => false,
                FloorStart::Floor(_)
                | FloorStart::Abstain
                | FloorStart::AbstainAfterLoss(_)
                | FloorStart::AbstainUnder(_)
                | FloorStart::AbstainForLock(_) => true,
            };
        Self { intact: stored && journal && !lost, lost, anchor_file }
    }
}

/// What the execution layer's chain says about commits, from its head down.
enum HeadChain {
    /// It leads down to the genesis block and no header carries a QC.
    Genesis,
    /// Its headers carry verified commit QCs, down to a block one of them names.
    Commit,
    /// It leads down to the block of a commit already known.
    Joined,
}

/// The execution layer's chain could not be judged at the start (its head was
/// not read, a block not served, no commit within the walk): asked again until
/// it is, with a growing pause.
#[derive(Debug)]
pub(super) struct LayerLook {
    why: String,
    /// What the start's files allow when the chain shows no commit.
    genesis: GenesisRule,
    pub(super) next: std::time::Instant,
    pause: std::time::Duration,
}

/// A chain read down after a start, from the lock's block or a withheld
/// certificate's, for the commits its headers name. Each header is taken by
/// its hash, which the header above it (the first: the certificate) names. A
/// header may name any committed ancestor, so the walk ends at C, at the first
/// block a header above named, or once a header names its own parent.
#[derive(Debug)]
pub(super) struct HeadWalk {
    from: B256,
    /// The view of the certificate on `from`.
    view: u64,
    /// The next header to read; none once this chain is done.
    cursor: Option<B256>,
    /// How many headers it may still read.
    pub(super) left: u64,
    /// The peer asked last for a header.
    asked: Option<super::PeerId>,
    /// The committed blocks named so far.
    named: Vec<B256>,
}

impl HeadWalk {
    pub(super) const fn new(from: B256, view: u64) -> Self {
        Self { from, view, cursor: Some(from), left: START_WALK, asked: None, named: Vec::new() }
    }
}

/// What a start's files say about genesis as the committed head.
#[derive(Debug, Clone, Copy)]
struct GenesisRule {
    /// The vote record is whole, no file speaks of a commit.
    nothing_known: bool,
    /// Nothing was ever written here.
    store_empty: bool,
}

/// The longest pause between two looks at the layer's chain.
const LAYER_PAUSE_MAX: std::time::Duration = std::time::Duration::from_secs(60);

/// M1: how long every endorsement may wait on the committed head before
/// it is reported, and how often after that.
pub(super) const CH_WAIT_ALERT: std::time::Duration = std::time::Duration::from_secs(60);

impl<E: ExecutionLayer> H2Service<E> {
    /// Keeps the committed-head marker in `path`
    /// (`<datadir>/`[`committed_head_marker::MARKER_FILE`]): read at start,
    /// written at every commit before the checkpoint.
    #[must_use]
    pub fn with_committed_head_file(mut self, path: std::path::PathBuf) -> Self {
        self.committed_head_file = Some(path);
        self
    }

    /// The CP1 anchor this node was seeded from at start (verified and bound
    /// to its snapshot by `cp1_anchor::seed_from_anchor`): its `CommitQC` and
    /// headers, a committed-head source.
    #[must_use]
    pub fn with_start_anchor(mut self, qc: QuorumCertificate, headers: Vec<(B256, Header)>) -> Self {
        self.start_anchor = Some((qc, headers));
        self
    }

    /// What the consensus directory held at start ([`StartRecord`]).
    #[must_use]
    pub const fn with_start_record(mut self, record: StartRecord) -> Self {
        self.start_record = record;
        self
    }

    /// The locks the store holds ([`crate::persistence::ConsensusStore::recorded_locks`]):
    /// those that verify as commits are sources of the start.
    #[must_use]
    pub fn with_recorded_locks(mut self, locks: Vec<QuorumCertificate>) -> Self {
        self.recorded_locks = locks;
        self
    }

    /// Turns the committed-head rule on without the rest of Profile 1's vote
    /// rules. Not a production switch (`h2_validator` enables the rule only
    /// through `with_vote_rules(VoteRules::PROFILE1)`): the multi-node tests
    /// run it on a mock fleet that cannot build Profile-1 headers.
    #[doc(hidden)]
    #[must_use]
    pub fn with_committed_head_rule_for_tests(mut self) -> Self {
        self.engine.enable_committed_head_rule();
        self
    }

    /// The committed head C the engine holds.
    pub const fn committed_head(&self) -> CommittedHead {
        self.engine.committed_head()
    }

    /// A held header: its link goes to the rule once its hash is checked.
    pub(super) fn note_committed_head_link(&mut self, block_hash: B256, header: &Header) {
        if !self.engine.committed_head_rule_active() || header.hash_slow() != block_hash {
            return;
        }
        if let Err(err) = self.engine.note_header_link(block_hash, header.number, header.parent_hash) {
            report_engine_error(&err, "committed-head link", &mut self.fatal);
        }
        self.check_committed_head_conflict();
    }

    /// As [`Self::note_committed_head_link`], for a header looked for.
    fn note_wanted_header(&mut self, block_hash: B256, header: &Header) {
        if header.hash_slow() != block_hash {
            return;
        }
        // The way down is a header longer: the layer's chain may join it now.
        self.committed_head_held = None;
        if let Err(err) = self.engine.note_wanted_header(block_hash, header.number, header.parent_hash) {
            report_engine_error(&err, "committed-head link", &mut self.fatal);
        }
        self.check_committed_head_conflict();
    }

    /// A pulled block authenticated below the verified anchor `qc`.
    pub(super) fn note_committed_head_sync(&mut self, block_hash: B256, header: &Header, qc: QuorumCertificate) {
        if !self.engine.committed_head_rule_active() || header.hash_slow() != block_hash {
            return;
        }
        // The halt first: the engine may release a held vote on the commit.
        self.note_pulled_commit(block_hash, header.parent_hash);
        if let Err(err) = self.engine.note_header_link(block_hash, header.number, header.parent_hash) {
            report_engine_error(&err, "committed-head link", &mut self.fatal);
        }
        // The anchor is a verified commit itself, above this block: until the
        // pull has reached it, only what extends it or the lock's block goes.
        for commit in [qc.block_hash, block_hash] {
            if let Err(err) = self.engine.note_verified_commit(commit, qc.clone()) {
                report_engine_error(&err, "committed-head sync anchor", &mut self.fatal);
            }
        }
        self.check_committed_head_conflict();
    }

    /// Enters the safety halt when the rule holds two verified commits on
    /// different chains (both sides proven: verified QCs, hash-checked
    /// links). `true` when halted.
    pub(super) fn check_committed_head_conflict(&mut self) -> bool {
        if self.safety_halt.is_some() {
            return true;
        }
        let Some(conflict) = self.engine.committed_head_conflict().cloned() else {
            return false;
        };
        let halt = SyncHalt {
            kind: HaltKind::Conflict,
            first: Certified {
                hash: conflict.head.0,
                number: conflict.head.1,
                qc: conflict.head_qc.unwrap_or_else(QuorumCertificate::genesis),
                origin: Origin::Committed,
            },
            second: Certified {
                hash: conflict.other.0,
                number: conflict.other.1,
                qc: conflict.other_qc,
                origin: Origin::Committed,
            },
        };
        let height = conflict.head.1.zip(conflict.other.1).map(|(head, other)| head.min(other));
        // The record names the earlier view too, where the proof rests on it.
        let source = conflict.first_view.map_or_else(
            || "committed-head".to_owned(),
            |(block, view)| format!("committed-head: {block} was committed in view {view} already"),
        );
        self.enter_safety_halt(&halt, &source, height);
        self.try_keep_first_commit();
        true
    }

    /// Hands the engine `event` and halts on what it found
    /// ([`Self::halt_on_found_conflict`]).
    pub(super) fn tell_engine(&mut self, event: super::ConsensusEvent) -> n42_h2_consensus::ConsensusResult<()> {
        let told = self.engine.process_event(event);
        self.halt_on_found_conflict();
        told
    }

    /// Two verified commits on different chains, found by the engine call
    /// just made or by a header checked: the halt is written and applied
    /// here, before a pull is finished, a message sent or a view report
    /// answered. Follows every call that can bring the engine a commit.
    /// `true` when this node is halted.
    pub(super) fn halt_on_found_conflict(&mut self) -> bool {
        if self.safety_halt.is_some() {
            return true;
        }
        self.engine.offer_verified_commits();
        if self.check_committed_head_conflict() {
            return true;
        }
        // The same commit against the committed chain, which knows it by
        // height and view: also where the rule is off.
        let commit = self.engine.last_committed_qc();
        if commit.view == 0 || self.judged_commit == Some((commit.view, commit.block_hash)) {
            return false;
        }
        self.judged_commit = Some((commit.view, commit.block_hash));
        let commit = commit.clone();
        self.commit_conflicts(commit.block_hash, &commit)
    }

    /// The commit step's marker write, after the conflict checks and
    /// before the checkpoint: `false` when the commit must go no further
    /// (halted, or the marker could not be written: every endorsement then
    /// waits until a later write succeeds, and nothing is finalised).
    ///
    /// The marker names the committed head the rule has *placed*, never a
    /// commit whose relation to it is still undecided (a link missing): that
    /// one stays pending, and the checkpoint written after this carries its
    /// QC, so a restart re-checks it against the marker's head instead of
    /// forgetting the old head. Nothing new placed: nothing written.
    pub(super) fn commit_committed_head(&mut self, block_hash: B256, commit_qc: &QuorumCertificate) -> bool {
        if !self.engine.committed_head_rule_active() {
            return true;
        }
        // Shown to stand on the placed commit by now, whether or not it was
        // when its certificate came.
        self.engine.place_commit(block_hash, commit_qc);
        if self.check_committed_head_conflict() {
            return false;
        }
        self.start_commits_apart &= self.engine.committed_head_apart();
        if self.start_commits_apart {
            return false;
        }
        let Some(path) = self.committed_head_file.clone() else {
            return true;
        };
        // Nothing placed yet (genesis, or the first commit still pending):
        // the existing marker stays; the commit's QC reaches the checkpoint.
        let Some((hash, height, qc)) = self.engine.placed_commit().map(|(hash, height, qc)| (hash, height, qc.clone())) else {
            return true;
        };
        if hash != block_hash {
            warn!(target: "n42.h2.node", committed = ?block_hash, view = commit_qc.view, head = %hash, height,
                pending = self.engine.committed_head_pending(),
                "a commit not yet placed against the committed head (a header link missing): the marker keeps the placed head");
        }
        // A pulled block's certificate names one above it: not a marker a start
        // could check. The next commit writes it.
        if qc.block_hash != hash {
            return true;
        }
        if self.committed_head_marker_written == Some((hash, qc.view)) && !self.engine.committed_head_write_blocked() {
            return true;
        }
        // The first commit first: past this marker a start would not ask for
        // it again.
        let written = self.keep_first_commit().and_then(|()| {
            let marker = Marker { hash, height: Some(height), qc: Self::qc_bytes(&qc)? };
            committed_head_marker::write(&path, &marker).map_err(|err| err.to_string())
        });
        let blocked = written.is_err();
        match &written {
            Err(err) => error!(target: "n42.h2.node", path = %path.display(), %err, ?hash, height, view = qc.view,
                "could not write the committed-head marker; no vote or proposal until a write succeeds, the commit is not finalised"),
            Ok(()) => self.committed_head_marker_written = Some((hash, qc.view)),
        }
        if let Err(err) = self.engine.set_committed_head_write_blocked(blocked) {
            report_engine_error(&err, "committed-head marker", &mut self.fatal);
        }
        !blocked
    }

    /// Keeps a verified commit whose block is not shown to stand on the placed
    /// one: nothing is carried out by it, a pull takes it as an anchor, and
    /// it is looked at again whenever a header comes ([`Self::placed_held_commit`]).
    pub(super) fn hold_commit(&mut self, commit_qc: QuorumCertificate) {
        if self.held_commits.iter().any(|held| held.block_hash == commit_qc.block_hash) {
            return;
        }
        info!(target: "n42.h2.node", block = %commit_qc.block_hash, view = commit_qc.view,
            placed = ?self.engine.placed_commit().map(|(hash, height, _)| (hash, height)),
            "a verified commit is not carried out yet: the headers between it and the committed chain are missing");
        self.anchor_by_commit(&commit_qc);
        self.held_commits.push(commit_qc);
        // The oldest and the highest stay; the lowest of the others goes. The
        // rule keeps its certificate.
        if self.held_commits.len() > MAX_HELD_COMMITS {
            let highest = self.held_commits.iter().map(|held| held.view).max();
            let others = (1..self.held_commits.len()).filter(|at| Some(self.held_commits[*at].view) != highest);
            if let Some(lowest) = others.min_by_key(|at| self.held_commits[*at].view) {
                let lost = self.held_commits.remove(lowest);
                let first = self.held_lost.1.is_none();
                self.held_lost.0 += 1;
                self.held_lost.1.get_or_insert_with(std::time::Instant::now);
                if first && self.catch_up.is_some() {
                    warn!(target: "n42.h2.node", block = %lost.block_hash, view = lost.view, kept = MAX_HELD_COMMITS,
                        "a pull is running and more verified commits wait for their headers than are held; this one is carried out with a later one (further ones are counted once a minute)");
                } else if first {
                    error!(target: "n42.h2.node", block = %lost.block_hash, view = lost.view, kept = MAX_HELD_COMMITS,
                        "too many verified commits wait for their headers; this one is not carried out by itself any more (further ones are counted once a minute)");
                }
            }
        }
    }

    /// Counts, once a minute, the commits given up since the last line.
    pub(super) fn say_lost_commits(&mut self, now: std::time::Instant) {
        if let (count, Some(at)) = self.held_lost
            && now.saturating_duration_since(at) >= LOST_EVERY
        {
            self.held_lost = (0, (count > 0).then_some(now));
            if count > 0 {
                warn!(target: "n42.h2.node", count, kept = MAX_HELD_COMMITS, waiting = self.held_commits.len(),
                    "verified commits that waited for their headers were given up in the last minute; a later one carries them out");
            }
        }
    }

    /// The highest held commit whose block is on the placed commit's chain by
    /// now. Those below it on that chain go with it.
    pub(super) fn placed_held_commit(&mut self) -> Option<QuorumCertificate> {
        if self.held_commits.is_empty() || self.halt_on_found_conflict() {
            return None;
        }
        // Only a header or a placed commit changes the answer.
        let (now, changes) = (std::time::Instant::now(), self.engine.committed_head_changes());
        if self.held_looked.is_some_and(|(looked, at)| looked == changes && now.saturating_duration_since(at) < LOOK_EVERY) {
            return None;
        }
        let engine = &self.engine;
        let (placed, held): (Vec<_>, Vec<_>) =
            std::mem::take(&mut self.held_commits).into_iter().partition(|qc| engine.on_placed_chain(qc.block_hash));
        self.held_commits = held;
        self.held_looked = Some((changes, now));
        let highest = placed.into_iter().max_by_key(|qc| qc.view)?;
        // One carried out meanwhile covers it.
        let number = self.known_height(&highest.block_hash);
        let covered = number.zip(self.committed_height).is_some_and(|(number, committed)| self.live_commit && number < committed);
        (!covered).then_some(highest)
    }

    /// Names, at a halt, what stays where it is: the commit carried out and
    /// what follows it, and what commits that were not carried out had moved
    /// while their headers were missing.
    pub(super) fn say_held_commits(&mut self) {
        if let (Some(conflict), Some((placed, height, qc))) = (self.engine.committed_head_conflict(), self.engine.placed_commit()) {
            let (lock, last) = (self.engine.locked_qc(), self.engine.last_committed_qc());
            error!(target: "n42.h2.node", %placed, height, view = qc.view, other = %conflict.other.0, other_view = conflict.other_qc.view,
                marker = ?self.committed_head_marker_written, head = %self.driver.head(), committed_height = ?self.committed_height,
                lock = %lock.block_hash, lock_view = lock.view, last_commit = %last.block_hash, last_commit_view = last.view,
                "what this node had moved for the commit it carried out before the other one was found: the marker, the execution layer's head and tags, the height served; none of it is taken back");
        }
        for held in std::mem::take(&mut self.held_commits) {
            let (lock, last) = (self.engine.locked_qc(), self.engine.last_committed_qc());
            error!(target: "n42.h2.node", block = %held.block_hash, view = held.view,
                lock = %lock.block_hash, lock_view = lock.view, last_commit = %last.block_hash, last_commit_view = last.view,
                placed = ?self.engine.placed_commit().map(|(hash, height, _)| (hash, height)),
                "a verified commit was waiting for its headers at the halt: the lock and the checkpoint's last commit may name it, the committed-head marker and the execution layer do not follow it");
        }
    }

    /// A pull gives the block at `number` to the execution layer.
    pub(super) fn note_pull_released(&mut self, number: u64) {
        let (low, high) = self.pull_released.unwrap_or((number, number));
        self.pull_released = Some((low.min(number), high.max(number)));
    }

    /// Names, at a halt, the heights the last pull gave to the execution layer.
    pub(super) fn say_pull_released(&self) {
        if let Some((lowest, highest)) = self.pull_released {
            error!(target: "n42.h2.node", lowest, highest,
                "the last pull gave the execution layer the blocks of these heights before the halt; they may not belong to this node's chain, and the layer's head may be one of them");
        }
    }

    /// The commit this node carries out: the engine's last one when its block
    /// is on the placed commit's chain, else the placed one. A restored one
    /// that failed its check is absent.
    pub(super) fn carried_commit(&self) -> Option<QuorumCertificate> {
        let last = self.engine.trusted_last_committed_qc();
        match self.engine.placed_commit() {
            Some((hash, _, qc)) if last.is_none_or(|last| !self.engine.on_placed_chain(last.block_hash)) => {
                // A pulled block's certificate names one above it.
                (qc.block_hash == hash).then(|| qc.clone())
            }
            _ => last.cloned(),
        }
    }

    /// The link of a pulled payload.
    pub(super) fn note_payload_link(&mut self, number: u64, block_hash: B256, parent: B256) {
        if let Err(err) = self.engine.note_header_link(block_hash, number, parent) {
            report_engine_error(&err, "committed-head link", &mut self.fatal);
        }
        self.check_committed_head_conflict();
    }

    /// Whether the execution layer's head may go to the pulled block: not
    /// when this node is halted, not to a block links show beside the placed
    /// commit's chain, and above that commit only to one shown to descend
    /// from it. A block below it whose place is not known may be the head on
    /// the way there, and nothing more ([`Self::return_head_to_placed`]).
    pub(super) async fn may_head_pulled(&mut self, number: u64, block_hash: B256) -> bool {
        if self.halt_on_found_conflict() {
            return false;
        }
        let Some((placed, at, _)) = self.engine.placed_commit() else {
            return true;
        };
        let beside = self.engine.beside_placed_chain(block_hash);
        if !beside && (number < at || self.engine.on_placed_chain(block_hash)) {
            return true;
        }
        if !beside {
            self.note_el_links(block_hash, at, Some(placed)).await;
        }
        let joined = !self.check_committed_head_conflict() && self.engine.on_placed_chain(block_hash);
        if !joined {
            warn!(target: "n42.h2.node", number, %block_hash, %placed, placed_height = at,
                "a pulled block is not shown to stand on the committed chain; the execution layer's head stays");
        }
        joined
    }

    /// Moves the execution layer's head back to the placed commit's chain once
    /// links show it beside: to the highest block of that chain the layer
    /// holds. The pull that led there ends. `true` when it moved.
    pub(super) async fn return_head_to_placed(&mut self, events: &mut Vec<super::ServiceEvent>) -> bool {
        let now = std::time::Instant::now();
        if self.head_looked.is_some_and(|at| now.saturating_duration_since(at) < LOOK_EVERY) {
            return false;
        }
        self.head_looked = Some(now);
        let head = self.driver.head();
        if !self.engine.beside_placed_chain(head) || self.halt_on_found_conflict() {
            return false;
        }
        let Some((placed, at, _)) = self.engine.placed_commit().map(|(hash, height, qc)| (hash, height, qc.view)) else {
            return false;
        };
        let mut cursor = placed;
        for _ in 0..=START_WALK {
            let Some(header) = self.layer().header(cursor).await else {
                let Some(parent) = self.engine.linked_parent(&cursor) else { break };
                cursor = parent;
                continue;
            };
            self.abandon_pulled_imports();
            self.finish_catch_up(events, false);
            if let Err(err) = self.driver.head_to_pulled(cursor).await {
                warn!(target: "n42.h2.node", block = %cursor, %err, "the execution layer's head could not go back to the committed chain; tried again");
                return false;
            }
            // A layer may answer VALID to a move to an ancestor and stay
            // where it is until another block of the chain comes.
            let latest = self.layer().latest().await;
            if latest == Some((header.number, cursor)) {
                warn!(target: "n42.h2.node", from = %head, to = %cursor, number = header.number, %placed, placed_height = at,
                    "the execution layer's head was beside the committed chain by the headers that came; it is back on it");
            } else {
                warn!(target: "n42.h2.node", from = %head, to = %cursor, number = header.number, %placed, placed_height = at, ?latest,
                    "the execution layer's head is beside the committed chain by the headers that came; the layer was told to go back and has not moved yet");
            }
            self.imported_height = Some(header.number);
            self.sync_head = self.sync_head.filter(|(_, hash)| !self.engine.beside_placed_chain(*hash));
            return true;
        }
        debug!(target: "n42.h2.node", %head, %placed, "the execution layer's head is beside the committed chain and the layer holds no block of that chain the headers reach");
        false
    }

    /// The commit the marker names, taken as placed before any other source.
    pub(super) async fn restore_placed_commit(&mut self) {
        if !self.engine.committed_head_rule_active() || self.engine.placed_commit().is_some() {
            return;
        }
        let Some(marker) = self.committed_head_file.as_deref().and_then(|path| committed_head_marker::read(path).ok().flatten()) else {
            return;
        };
        let Some(qc) = self.engine.decode_commit_qc_strict(&marker.qc).ok().filter(|qc| qc.block_hash == marker.hash) else {
            return;
        };
        let height = match marker.height {
            Some(height) => height,
            None => match self.layer().header(marker.hash).await {
                Some(header) => header.number,
                None => return,
            },
        };
        self.check_restored_commit();
        let view = qc.view;
        self.engine.restore_placed_commit(marker.hash, height, qc);
        // A checkpoint names a commit that still waited for its place; the lock
        // is then the last one.
        let kept = self.engine.trusted_last_committed_qc().filter(|kept| kept.view != view).cloned();
        if let Some(kept) = kept.filter(|_| self.engine.take_lock_as_last_commit()) {
            self.note_el_links(kept.block_hash, height, Some(marker.hash)).await;
            if kept.view > view && !self.engine.on_placed_chain(kept.block_hash) {
                self.hold_commit(kept);
            }
        }
        let last = self.engine.last_committed_qc();
        let (last, later) = (last.block_hash, last.view > view);
        if last != B256::ZERO && last != marker.hash {
            self.restored_waiting = later;
            self.note_el_links(last, height, Some(marker.hash)).await;
            // A halted start compares nothing further, and what it serves goes
            // by the placed commit.
            if self.safety_halt.is_some()
                && let Some(qc) = self.engine.trusted_last_committed_qc().cloned()
            {
                self.engine.place_commit(last, &qc);
            }
        }
    }

    /// A certificate in gov5's H2 wire encoding.
    fn qc_bytes(qc: &QuorumCertificate) -> Result<Vec<u8>, String> {
        let wire = n42_h2_consensus::wire_bridge::qc_to_wire(qc).map_err(|err| err.to_string())?;
        n42_h2_wire::h2_wire::encode_h2_qc(&wire).map_err(|err| err.to_string())
    }

    /// Keeps the first commit after a start and the locks it is compared with
    /// on disk ([`first_commit_file`]) while the headers between them are
    /// missing, so that a restart after later commits goes on with it, and
    /// removes the file once these have decided (a conflict: once the halt is
    /// on disk).
    fn keep_first_commit(&mut self) -> Result<(), String> {
        let Some(path) = self.committed_head_file.as_deref().map(first_commit_file::first_commit_path) else {
            return Ok(());
        };
        let halted = self.engine.committed_head_conflict().is_some() || self.safety_halt.is_some();
        let record = match self.engine.compared_first_commit().filter(|_| !halted) {
            Some(((_, height), commit, locks)) => {
                let locks = locks.iter().map(|(lock, joined)| Ok((*joined, Self::qc_bytes(lock)?))).collect::<Result<_, String>>()?;
                Some(FirstCommitRecord { height, commit: Self::qc_bytes(&commit)?, locks })
            }
            None => None,
        };
        if record == self.first_commit_kept {
            return Ok(());
        }
        // The one a start could not read is kept for whoever looks into it.
        if self.first_commit_damaged && record.is_some() {
            if let Some(kept) = first_commit_file::set_aside(&path).map_err(|err| format!("{}: {err}", path.display()))? {
                warn!(target: "n42.h2.node", kept = %kept.display(), "the unreadable record of the first commit is moved aside: keep it and report it");
            }
            self.first_commit_damaged = false;
        }
        match &record {
            Some(record) => first_commit_file::write(&path, record),
            None if halted && !self.safety_halt_file.as_deref().is_some_and(|halt| crate::safety_halt::load(halt).is_some()) => return Ok(()),
            None => first_commit_file::remove(&path),
        }
        .map_err(|err| format!("{}: {err}", path.display()))?;
        self.first_commit_kept = record;
        Ok(())
    }

    /// [`Self::keep_first_commit`] outside the commit step, which tries again.
    pub(super) fn try_keep_first_commit(&mut self) {
        if let Err(err) = self.keep_first_commit() {
            error!(target: "n42.h2.node", %err, "could not write down the first commit and the locks it is compared with; tried again");
        }
    }

    /// What [`Self::keep_first_commit`] of an earlier run left, every
    /// certificate verified.
    fn kept_first_commit(&self, marker: &std::path::Path) -> Result<Option<(FirstCommitRecord, ComparedCommit)>, String> {
        let path = first_commit_file::first_commit_path(marker);
        let Some(record) = first_commit_file::read(&path)? else {
            return Ok(None);
        };
        let failed = |err: String| format!("{}: {err}", path.display());
        let commit = self.engine.decode_commit_qc_strict(&record.commit).map_err(failed)?;
        let mut locks = Vec::with_capacity(record.locks.len());
        for (joined, lock) in &record.locks {
            let wire = n42_h2_wire::h2_wire::decode_h2_qc(lock).map_err(|err| failed(err.to_string()))?;
            let lock = self.engine.verify_header_qc(&wire).map_err(|err| failed(err.to_string()))?;
            locks.push((lock.ok_or_else(|| failed("no validator set for a lock's view".to_owned()))?, *joined));
        }
        let compared = ((commit.block_hash, record.height), commit, locks);
        Ok(Some((record, compared)))
    }

    /// M1: every endorsement waits while C is unavailable or a verified
    /// commit is pending (its block's links never reach this node). Correct
    /// (condition 1: never a halt, never an allow), but silent: past
    /// [`CH_WAIT_ALERT`] it is an ERROR once per [`CH_WAIT_ALERT`], naming
    /// what it waits on, and the gauge
    /// [`crate::ops::METRIC_COMMITTED_HEAD_WAIT_SECONDS`] reads the wait.
    /// `true` when it reported.
    pub(super) fn report_committed_head_wait(&mut self, now: std::time::Instant) -> bool {
        if !self.engine.committed_head_rule_active() || self.safety_halt.is_some() {
            return false;
        }
        let head = self.engine.committed_head();
        let pending = self.engine.committed_head_pending_commits();
        let layer = self.committed_head_layer.as_ref().map(|look| look.why.as_str());
        let lock_apart = self.engine.lock_not_joined_to_committed_head();
        let passed = self.engine.commit_not_on_the_locks_chain().or_else(|| self.engine.commit_passed_over());
        let waiting = head == CommittedHead::Unavailable
            || self.engine.committed_head_apart()
            || lock_apart
            || passed.is_some()
            || !pending.is_empty()
            || layer.is_some()
            || self.engine.committed_head_write_blocked();
        if !waiting {
            if self.committed_head_wait.take().is_some() {
                metrics::gauge!(crate::ops::METRIC_COMMITTED_HEAD_WAIT_SECONDS).set(0.0);
            }
            return false;
        }
        // A head that moves (a long pull below its anchor) is no stand.
        if std::mem::replace(&mut self.committed_head_wait_on, head) != head {
            self.committed_head_wait = None;
        }
        let (since, reported) = *self.committed_head_wait.get_or_insert((now, None));
        let waited = now.saturating_duration_since(since);
        metrics::gauge!(crate::ops::METRIC_COMMITTED_HEAD_WAIT_SECONDS).set(waited.as_secs_f64());
        if waited < CH_WAIT_ALERT || reported.is_some_and(|at| now.saturating_duration_since(at) < CH_WAIT_ALERT) {
            return false;
        }
        self.committed_head_wait = Some((since, Some(now)));
        error!(target: "n42.h2.node", waited_s = waited.as_secs(), ?head, ?pending, layer, lock_apart, ?passed, missing = ?self.engine.committed_head_missing_links().0,
            placed = ?self.engine.placed_commit().map(|(hash, height, qc)| (hash, height, qc.view)),
            write_blocked = self.engine.committed_head_write_blocked(),
            "votes and proposals wait on the committed head: none known that agrees with the lock, a verified commit not shown on the last placed one because headers are missing (a block waits until it is shown to extend both), an execution layer above the head whose chain could not be judged, a lock whose block is not shown to stand on it, or a failed marker write; one header or certificate that comes ends it. With no commit placed here and none coming: install again from a snapshot that carries a certificate for its block");
        true
    }

    /// The execution layer for a read this loop waits for: at a start, before
    /// anything is signed, as long as it takes, later no longer than
    /// [`LOOK_LIMIT`].
    pub(super) fn layer(&self) -> Layer<E> {
        Layer { el: self.driver.execution_layer_arc(), pace: (!self.layer_patient).then(|| std::sync::Arc::clone(&self.layer_pace)) }
    }

    /// Notes the hash-checked links from `from` down to height `down_to` or
    /// the block `stop_at` (at most [`START_WALK`] steps), stopping at the
    /// first block the execution layer does not hold.
    async fn note_el_links(&mut self, from: B256, down_to: u64, stop_at: Option<B256>) -> Option<u64> {
        let mut cursor = from;
        let mut top = None;
        for _ in 0..=START_WALK {
            let header = self.layer().header(cursor).await?;
            top.get_or_insert(header.number);
            if let Err(err) = self.engine.note_header_link(cursor, header.number, header.parent_hash) {
                report_engine_error(&err, "committed-head link", &mut self.fatal);
            }
            if header.number <= down_to || header.number == 0 || stop_at == Some(cursor) {
                break;
            }
            cursor = header.parent_hash;
        }
        top
    }

    /// Fills the header links the committed-head rule lacks to place a
    /// pending commit or judge a held signature, from the headers held here
    /// and the execution layer (hash-checked); a link neither has is asked
    /// again after a second, then of the peers too, by hash.
    pub(super) async fn fill_committed_head_links(&mut self) {
        if !self.engine.committed_head_rule_active() || self.safety_halt.is_some() {
            return;
        }
        let now = std::time::Instant::now();
        if self.committed_head_looked.is_none_or(|at| now.saturating_duration_since(at) >= LOOK_EVERY) {
            self.committed_head_looked = Some(now);
            // Boxed: rare, and the step's own future stays small.
            if self.committed_head_lock.is_some() {
                Box::pin(self.walk_from_lock(now)).await;
            }
            if self.committed_head_withheld.is_some() {
                Box::pin(self.walk_from_withheld(now)).await;
            }
            if self.engine.awaits_first_commit() {
                Box::pin(self.seek_first_commit(now)).await;
            }
            if self.committed_head_layer.as_ref().is_some_and(|look| now >= look.next) {
                Box::pin(self.look_at_layer_again(now)).await;
            }
            if !self.engine.committed_head_aside().is_empty() {
                Box::pin(self.settle_committed_head_aside()).await;
            }
            if self.engine.commit_not_on_the_locks_chain().is_some() {
                // Asked again in this step's drain, also when nothing changed.
                self.committed_head_held = None;
            }
            if self.committed_head_marker_owed {
                self.write_start_marker();
            }
            if self.held_below_placed.is_some() {
                Box::pin(self.serve_placed_once_held()).await;
            }
            self.try_keep_first_commit();
            self.say_unmet_commit();
            self.say_lost_commits(now);
            self.say_committed_head();
        }
        let from = std::time::Instant::now();
        for _ in 0..64 {
            if self.safety_halt.is_some() {
                return;
            }
            let Some((missing, again)) = self.next_missing_link() else {
                return;
            };
            let header = match self.block_headers.get(&missing).cloned() {
                Some(header) => Some(header),
                // The question that is open brings it with the others, compared
                // once, or shows that it is not needed.
                None if self.layer_asked.is_some() && self.layer_cut.is_none() => return,
                // Slow: the rest is read with the next look.
                None if self.headers_read.is_some_and(|at| at.elapsed() < LOOK_EVERY) => return,
                None => {
                    let header = self.layer().header(missing).await;
                    if from.elapsed() >= LOOK_LIMIT && !self.layer_patient {
                        self.headers_read = Some(std::time::Instant::now());
                    }
                    header
                }
            };
            match header {
                Some(header) => self.note_wanted_header(missing, &header),
                None => {
                    let now = std::time::Instant::now();
                    // Not on the first miss: the block's own body is usually
                    // on its way.
                    // Nothing else brings those a passed commit waits for.
                    let at_once =
                        again || self.engine.commit_passed_over().is_some() || self.engine.commit_not_on_the_locks_chain().is_some();
                    if at_once
                        && self.catch_up.is_none()
                        && !self.imported_or_importing(&missing)
                        && self.ask_all_peers_by_hash(missing, now)
                    {
                        info!(target: "n42.h2.node", block = %missing, "a header the committed-head rule lacks; asking peers by hash");
                    }
                    self.link_missed(missing, now);
                    if again {
                        return;
                    }
                    continue;
                }
            }
            let (wanted, aside) = self.engine.committed_head_missing_links();
            if wanted.contains(&missing) || aside.contains(&missing) {
                self.link_missed(missing, std::time::Instant::now());
                return;
            }
        }
    }

    /// Says once for each commit that the lock's chain leads down to the
    /// committed head without it; the wait itself is reported with the others.
    fn say_unmet_commit(&mut self) {
        // A pull places commits as it goes, and nothing is voted for then.
        if self.catch_up.is_some() {
            return;
        }
        let unmet = self.engine.commit_not_on_the_locks_chain();
        if let Some((block, view)) = unmet.filter(|_| unmet != self.committed_head_unmet) {
            error!(target: "n42.h2.node", %block, commit_view = view, head = ?self.engine.committed_head(),
                lock = %self.engine.locked_qc().block_hash, lock_view = self.engine.locked_qc().view,
                "a verified commit is not shown on the chain this node votes for: no vote, commit vote or proposal on that chain until the headers decide; asking for them");
        }
        self.committed_head_unmet = unmet;
    }

    /// The next header to look for, and whether it was missed before. One
    /// votes wait for comes at once; after that one missed a second, the one
    /// missed longest ago first, so a header nobody serves keeps no other
    /// back; then those nothing waits for. Of the missed, those votes wait for
    /// and the others take turns.
    pub(super) fn next_missing_link(&mut self) -> Option<(B256, bool)> {
        let (wanted, aside) = self.engine.committed_head_missing_links();
        self.committed_head_missed.retain(|hash, _| wanted.contains(hash) || aside.contains(hash));
        let fresh = |of: &[B256]| of.iter().find(|hash| !self.committed_head_missed.contains_key(*hash)).copied();
        if let Some(fresh) = fresh(&wanted) {
            return Some((fresh, false));
        }
        if self.committed_head_link_miss.is_none_or(|(_, at)| at.elapsed() >= std::time::Duration::from_secs(1)) {
            let turn = |of: &[B256]| of.iter().filter_map(|hash| Some((self.committed_head_missed.get(hash)?, *hash))).min().map(|(_, hash)| hash);
            let (wanted, aside) = (turn(&wanted), turn(&aside));
            let aside_next = wanted.is_none() || (self.committed_head_aside_next && aside.is_some());
            if let Some(missed) = if aside_next { aside } else { wanted } {
                self.committed_head_aside_next = !aside_next;
                return Some((missed, true));
            }
        }
        fresh(&aside).map(|hash| (hash, false))
    }

    /// `missing` was not found at `now`: it goes to the end of the turns.
    pub(super) fn link_missed(&mut self, missing: B256, now: std::time::Instant) {
        self.committed_head_link_miss = Some((missing, now));
        self.committed_head_misses += 1;
        self.committed_head_missed.insert(missing, self.committed_head_misses);
    }

    /// Verified commits below C that links do not join to it: the execution
    /// layer's chain says whether they are on C's. Nothing waits for that
    /// unless it holds another block there; then the headers decide.
    pub(super) async fn settle_committed_head_aside(&mut self) {
        let CommittedHead::Known { hash, height } = self.engine.committed_head() else {
            return;
        };
        let layer = self.layer();
        for (aside, known) in self.engine.committed_head_aside() {
            let Some(at) = known else {
                if let Some(header) = layer.header(aside).await {
                    self.note_committed_head_link(aside, &header);
                }
                continue;
            };
            if let Some(on_chain) = layer.joins((aside, at), (hash, height)).await
                && let Err(err) = self.engine.settle_committed_head_aside(aside, on_chain)
            {
                report_engine_error(&err, "committed-head aside", &mut self.fatal);
            }
        }
        self.check_committed_head_conflict();
    }

    /// Reads the headers from the lock's block down. Votes go by the lock
    /// meanwhile.
    async fn walk_from_lock(&mut self, now: std::time::Instant) {
        let Some(mut walk) = self.committed_head_lock.take() else {
            return;
        };
        let (lock, view) = (self.engine.locked_qc().block_hash, self.engine.locked_qc().view);
        if walk.from != lock {
            walk = HeadWalk::new(lock, view);
        }
        self.read_headers_down(&mut walk, None, now).await;
        // A member that waits for a commit looks at a later lock too.
        if walk.cursor.is_some() || self.engine.awaits_first_commit() {
            self.committed_head_lock = Some(walk);
        }
    }

    /// Reads the headers from a withheld certificate's block down to C or the
    /// lock's block. It only learns commit QCs: the certificate stays withheld
    /// and is no reason to vote or propose.
    async fn walk_from_withheld(&mut self, now: std::time::Instant) {
        // A commit decided here at or above the certificate's view leaves
        // nothing to learn below it.
        let decided = self.engine.last_committed_qc().view;
        let Some(mut walk) = self.committed_head_withheld.take().filter(|walk| walk.view > decided) else {
            return;
        };
        let lock = self.engine.locked_qc().block_hash;
        let stop = (lock != walk.from).then_some(lock);
        self.read_headers_down(&mut walk, stop, now).await;
        if walk.cursor.is_some() {
            self.committed_head_withheld = Some(walk);
        }
    }

    /// Takes `walk` on, each verified commit QC a source, to its end (see
    /// [`HeadWalk`]), `stop` or the bound. A header neither here nor
    /// on the execution layer is asked of one peer at once, and of the next at
    /// a later look when it has not come.
    async fn read_headers_down(&mut self, walk: &mut HeadWalk, stop: Option<B256>, now: std::time::Instant) {
        let from = std::time::Instant::now();
        for _ in 0..64 {
            // Slow: the next look goes on from here.
            if from.elapsed() >= LOOK_LIMIT && !self.layer_patient {
                return;
            }
            let Some(cursor) = walk
                .cursor
                .filter(|cursor| walk.left > 0 && *cursor != B256::ZERO && *cursor != self.engine.genesis_block() && Some(*cursor) != stop)
            else {
                walk.cursor = None;
                return;
            };
            let header = match self.block_headers.get(&cursor).filter(|header| header.hash_slow() == cursor).cloned() {
                Some(header) => Some(header),
                None => self.layer().header(cursor).await,
            };
            let Some(header) = header else {
                // A withheld certificate's own block has its own asking, less
                // and less often.
                let asked_for = self.engine.withheld_entry_qc().is_some_and(|qc| qc.block_hash == cursor);
                if self.catch_up.is_none() && !asked_for && !self.imported_or_importing(&cursor) && self.ask_next_peer_by_hash(cursor, &mut walk.asked, now) {
                    info!(target: "n42.h2.node", block = %cursor, from = %walk.from, "a header below a certificate is missing after the start; asking a peer by hash");
                }
                return;
            };
            walk.left -= 1;
            self.note_committed_head_link(cursor, &header);
            let reached = matches!(self.engine.committed_head(), CommittedHead::Known { height, .. } if header.number <= height);
            let mut done = reached || header.number == 0 || walk.named.contains(&cursor);
            if let Some(qc) = self.header_commit(&header).filter(|_| !done) {
                if !walk.named.contains(&qc.block_hash) {
                    self.learn_commit(&qc, "a header below a certificate");
                }
                done = qc.block_hash == header.parent_hash;
                walk.named.push(qc.block_hash);
            }
            walk.cursor = (!done).then_some(header.parent_hash);
        }
    }

    /// This member started without a commit: any verified commit QC that
    /// agrees with its lock ends the wait, old or new. Asks the peers for their highest commit, and lets the
    /// execution layer's chain join what links do not; the headers from the
    /// lock's block down are read by [`Self::walk_from_lock`].
    async fn seek_first_commit(&mut self, now: std::time::Instant) {
        if let Some((commits, lock)) = self.engine.first_commit_undecided() {
            let layer = self.layer();
            for (hash, height) in commits {
                if self.row_above(&layer, lock, (hash, height)).await.is_some()
                    && let Err(err) = self.engine.admit_first_commit(hash)
                {
                    report_engine_error(&err, "first commit", &mut self.fatal);
                }
            }
        }
        let due = self.committed_head_asked.is_none_or(|at| now.saturating_duration_since(at) >= ASK_PEERS_EVERY);
        if due && self.engine.awaits_first_commit() {
            for peer in self.transport.connected_peer_ids() {
                if self.transport.speaks_commit_qc(&peer) {
                    self.committed_head_asked = Some(now);
                    self.transport.request_commit_qc(peer, n42_h2_net::sync_v11::commit_qc::CommitQcRequest::HIGHEST);
                }
            }
        }
        if !self.engine.awaits_first_commit() {
            info!(target: "n42.h2.node", head = ?self.engine.committed_head(), "a verified commit ended the wait for a committed head");
            self.try_keep_first_commit();
        }
        if !self.check_committed_head_conflict()
            && let Err(err) = self.engine.recheck_committed_head_hold()
        {
            report_engine_error(&err, "committed-head hold", &mut self.fatal);
        }
    }

    /// The verified `CommitQC` a header carries.
    fn header_commit(&self, header: &Header) -> Option<QuorumCertificate> {
        let extra = n42_h2_consensus::header_rules::decode_profile1_extra(&header.extra_data).ok()?;
        self.engine.decode_commit_qc_strict(&extra.qc).ok()
    }

    /// A verified commit found outside consensus messages: the lock first (it
    /// protects the commit whether or not its header is here), then C.
    fn learn_commit(&mut self, qc: &QuorumCertificate, road: &'static str) {
        self.adopt_fetched_qc(qc, road, Some(super::SYNC_ANCHOR_DOMAIN));
        if let Err(err) = self.engine.note_verified_commit(qc.block_hash, qc.clone()) {
            report_engine_error(&err, "a learnt commit", &mut self.fatal);
        }
        self.check_committed_head_conflict();
    }

    /// The answer to the question for a peer's highest commit. Its headers
    /// were checked against the QC and each other.
    pub(super) fn highest_commit_fetched(&mut self, peer: super::PeerId, reply: Result<Vec<u8>, String>) {
        if !self.engine.awaits_first_commit() || self.safety_halt.is_some() {
            return;
        }
        let request = n42_h2_net::sync_v11::commit_qc::CommitQcRequest::HIGHEST;
        let checked = match reply.and_then(|payload| n42_h2_net::sync_v11::commit_qc::check_commit_qc(&request, &payload)) {
            Ok(checked) => checked,
            Err(reason) => {
                info!(target: "n42.h2.node", %peer, reason, "no highest commit from this peer");
                return;
            }
        };
        let verdict = self.engine.verify_sync_anchor_qc(&checked.qc);
        if self.shows_a_wrong_last_view(&checked.qc)
            || verdict == n42_h2_consensus::SyncQcVerdict::Void
            || checked.headers.iter().any(|(_, header)| self.void_header_refusal(header).is_some()) {
            return self.set_peer_aside(peer);
        }
        let n42_h2_consensus::SyncQcVerdict::Anchor(qc) = verdict else {
            warn!(target: "n42.h2.node", %peer, "the highest commit a peer named does not verify");
            return;
        };
        for (hash, header) in &checked.headers {
            self.note_committed_head_link(*hash, header);
        }
        info!(target: "n42.h2.node", %peer, view = qc.view, block = %qc.block_hash, "a peer's highest commit");
        self.learn_commit(&qc, "a peer's highest commit");
    }

    /// The first block down the chain of `lock` that the execution layer's
    /// chain holds, when that holds `commit` below it too: then the lock's
    /// block descends from the commit by the layer's chain. No bound but the
    /// links held.
    // Shared, the borrow would make the step's future not `Send`.
    #[allow(clippy::needless_pass_by_ref_mut)]
    async fn row_above(&mut self, layer: &Layer<E>, lock: B256, commit: (B256, u64)) -> Option<B256> {
        let mut links = Vec::new();
        let mut cursor = lock;
        while let Some((height, parent)) = self.engine.header_link(&cursor).filter(|(height, _)| *height >= commit.1) {
            links.push((cursor, height));
            cursor = parent;
        }
        let top = layer.highest_held(&links, &mut None).await?;
        layer.joins(commit, top).await?.then_some(top.0)
    }

    /// Asks the execution layer's chain about the commits that hold back the
    /// votes, above the committed head as well as below it, and waits for the
    /// answer: at a start only, before anything is signed.
    async fn join_passed_commits(&mut self) {
        if let Some(question) = self.layer_question() {
            let mut answer = LayerAnswer::default();
            question.ask(self.driver.execution_layer_arc(), &mut answer).await;
            self.take_layer_answer(&answer);
        }
    }

    /// What the execution layer is asked about what holds back the votes now.
    fn layer_question(&self) -> Option<LayerQuestion> {
        let (block, commits) = self.engine.commits_to_join()?;
        let mut links = Vec::new();
        let mut below = block;
        while let Some((height, parent)) = self.engine.header_link(&below).filter(|_| links.len() < LAYER_LINKS) {
            links.push((below, height));
            below = parent;
        }
        Some(LayerQuestion { block, commits, links, below, found: self.layer_cut.and_then(|(_, found)| found) })
    }

    /// Asks the execution layer about what holds back the votes in the step in
    /// which it begins to, and again when that changes or a header came. The
    /// question runs on a task, one at a time and with a deadline: this loop
    /// goes on, and the votes stay held until an answer shows the way down
    /// ([`Self::settle_layer_answer`]).
    pub(super) fn look_below_held(&mut self) {
        if self.safety_halt.is_some() || self.fatal.is_some() {
            (self.layer_asked, self.layer_unanswered) = (None, None);
            return;
        }
        // A pull brings the headers itself, and nothing is voted for then.
        if !self.engine.committed_head_rule_active() || self.catch_up.is_some() || self.layer_asked.is_some() {
            return;
        }
        let held = self.engine.commits_to_join();
        if held.is_none() {
            (self.layer_unanswered, self.layer_cut) = (None, None);
        }
        if held == self.committed_head_held || self.layer_again_at().is_some_and(|at| std::time::Instant::now() < at) {
            return;
        }
        self.committed_head_held = held;
        let Some(question) = self.layer_question() else {
            return;
        };
        let (block, commits) = (question.block, question.commits.iter().map(|(hash, _)| *hash).collect());
        let low = question.links.last().map_or(block, |(hash, _)| *hash);
        let el = self.driver.execution_layer_arc();
        let first = (self.engine.pacemaker().timeout_duration(0) / 4).min(LAYER_ANSWER_LIMIT);
        let cuts = self.layer_cut.map_or(0, |(cuts, _)| cuts);
        let limit = first.saturating_mul(1 << cuts.min(16)).min(LAYER_ANSWER_CAP);
        let task = tokio::spawn(async move {
            let mut answer = LayerAnswer::default();
            let _ = tokio::time::timeout(limit, question.ask(el, &mut answer)).await;
            Some(answer)
        });
        self.layer_asked = Some(LayerAsked { block, commits, low, task });
    }

    /// When the layer may be asked again after a question without an answer.
    pub(super) fn layer_again_at(&self) -> Option<std::time::Instant> {
        self.layer_unanswered.filter(|_| self.layer_asked.is_none()).map(|at| at + LOOK_EVERY)
    }

    /// Takes an answer that is here already, without waiting for one. `true`
    /// when it brought something.
    pub(super) async fn drain_layer_answer(&mut self) -> bool {
        let Some(asked) = self.layer_asked.as_mut().filter(|asked| asked.task.is_finished()) else {
            return false;
        };
        let answer = (&mut asked.task).await.ok().flatten();
        self.settle_layer_answer(answer)
    }

    /// Settles the question that is open. Its answer counts only while the
    /// same commits hold back the votes, and each part of it only where the
    /// block they are held back for now stands on the block that part is about.
    /// Else, and where none came, everything stays held and the layer is asked
    /// anew.
    pub(super) fn settle_layer_answer(&mut self, answer: Option<LayerAnswer>) -> bool {
        let Some(asked) = self.layer_asked.take() else {
            return false;
        };
        if self.safety_halt.is_some() || self.fatal.is_some() {
            return false;
        }
        if !answer.as_ref().is_some_and(|answer| answer.whole) {
            let (cuts, before) = self.layer_cut.unwrap_or_default();
            self.layer_cut = Some((cuts.saturating_add(1), answer.as_ref().and_then(|answer| answer.found).or(before)));
        }
        // Of one cut off what came counts, and the next goes on from there.
        let Some(mut answer) = answer.filter(|answer| answer.whole || !answer.headers.is_empty() || !answer.rows.is_empty()) else {
            self.layer_unanswered = Some(std::time::Instant::now());
            self.committed_head_held = None;
            debug!(target: "n42.h2.node", block = %asked.block, commits = ?asked.commits, "the execution layer did not answer about its chain in time; votes stay held, asked again");
            return false;
        };
        self.layer_unanswered = None;
        let now = self.engine.commits_to_join().filter(|(_, commits)| commits.iter().map(|(hash, _)| hash).eq(&asked.commits));
        let Some((block, _)) = now else {
            self.committed_head_held = None;
            return false;
        };
        if !self.stands_on(block, asked.low) {
            answer.headers.clear();
        }
        // The headers of this answer may lead to the row's block.
        let own: Vec<_> = answer.headers.iter().map(|(hash, _)| *hash).collect();
        answer.rows.retain(|(top, _)| own.contains(top) || self.stands_on(block, *top));
        let brought = !answer.rows.is_empty() || !answer.headers.is_empty();
        if !brought && block != asked.block {
            self.committed_head_held = None;
            return false;
        }
        if answer.whole {
            self.layer_cut = None;
        }
        let more = !answer.whole || (!answer.headers.is_empty() && answer.rows.is_empty());
        self.take_layer_answer(&answer);
        self.committed_head_held = if more { None } else { self.engine.commits_to_join() };
        brought
    }

    fn take_layer_answer(&mut self, answer: &LayerAnswer) {
        let headers: Vec<_> = answer.headers.iter().map(|(hash, header)| (*hash, header.number, header.parent_hash)).collect();
        if let Err(err) = self.engine.note_wanted_headers(&headers) {
            report_engine_error(&err, "committed-head links", &mut self.fatal);
        }
        for (top, commit) in &answer.rows {
            if self.safety_halt.is_some() || self.fatal.is_some() {
                return;
            }
            if let Err(err) = self.engine.join_passed_commit(*top, *commit) {
                report_engine_error(&err, "committed-head rows", &mut self.fatal);
            }
        }
        self.check_committed_head_conflict();
    }

    /// Whether the links lead from `block` down to `below`.
    fn stands_on(&self, block: B256, below: B256) -> bool {
        let mut cursor = block;
        for _ in 0..=LAYER_LINKS {
            if cursor == below {
                return true;
            }
            let Some((_, parent)) = self.engine.header_link(&cursor) else {
                return false;
            };
            cursor = parent;
        }
        false
    }

    /// The commit a start without a marker measures the others from: the
    /// anchor of an imported chain, or the checkpoint's when that is later and
    /// the execution layer's chain holds it above the anchor. Genesis needs
    /// none. `false`: that chain holds the two apart, and neither is taken:
    /// votes wait until the headers decide.
    async fn take_start_commit(&mut self, anchor: Option<QuorumCertificate>, checkpoint: Option<QuorumCertificate>) -> bool {
        let layer = self.layer();
        let mut base = match anchor {
            Some(qc) => {
                let height = match self.engine.header_link(&qc.block_hash) {
                    Some((height, _)) => Some(height),
                    None => layer.header(qc.block_hash).await.map(|header| header.number),
                };
                height.map(|height| (qc, height))
            }
            None => None,
        };
        if let Some(qc) = checkpoint.filter(|qc| base.as_ref().is_none_or(|(anchor, _)| qc.view > anchor.view))
            && let Some(header) = layer.header(qc.block_hash).await
            && layer.canonical(header.number, qc.block_hash).await
        {
            let joined = match &base {
                Some((anchor, height)) => layer.joins((anchor.block_hash, *height), (qc.block_hash, header.number)).await,
                None => Some(true),
            };
            if let Some((anchor, height)) = base.as_ref().filter(|_| joined == Some(false)) {
                error!(target: "n42.h2.node", anchor = %anchor.block_hash, anchor_height = height, anchor_view = anchor.view,
                    checkpoint = %qc.block_hash, height = header.number, view = qc.view,
                    "the execution layer's chain holds the checkpoint's commit and not the anchor of this chain: neither is taken, no vote and no marker until the headers decide");
                return false;
            }
            if joined == Some(true) {
                base = Some((qc, header.number));
            }
        }
        if let Some((qc, height)) = base {
            info!(target: "n42.h2.node", block = %qc.block_hash, height, view = qc.view,
                "no committed-head marker yet: the start measures from this commit, the marker is written before anything is signed");
            self.engine.restore_placed_commit(qc.block_hash, height, qc);
        }
        true
    }

    /// Writes the marker of a start that found none, tried again until it is
    /// written: nothing is signed before.
    fn write_start_marker(&mut self) {
        let placed = self.engine.placed_commit().map(|(hash, _, qc)| (hash, qc.clone()));
        if let Some((hash, qc)) = placed.filter(|(hash, qc)| qc.block_hash == *hash) {
            self.committed_head_marker_owed = !self.commit_committed_head(hash, &qc);
        }
    }

    /// Reads the execution layer's chain from `head` down to the first block a
    /// header above names as committed, a block of `known` or genesis: at most
    /// [`START_WALK`] headers, their links noted. Adds the verified commit QCs
    /// of the headers to `found`. `Err`: why the chain is not judged.
    async fn head_chain(&mut self, head: B256, known: &[B256], found: &mut Vec<QuorumCertificate>) -> Result<HeadChain, String> {
        let genesis = self.engine.genesis_block();
        let mut cursor = head;
        // A header that cannot be read hides a commit from the genesis rule,
        // not the commits below it.
        let mut unread: Option<String> = None;
        for _ in 0..START_WALK {
            if found.iter().any(|qc| qc.block_hash == cursor) {
                return Self::commit_chain(unread);
            }
            if cursor == genesis && genesis != B256::ZERO {
                return unread.map_or(Ok(HeadChain::Genesis), Err);
            }
            let Some(header) = self.layer().header(cursor).await else {
                return if known.contains(&cursor) {
                    Ok(HeadChain::Joined)
                } else {
                    Err(format!("the execution layer does not serve block {cursor}"))
                };
            };
            self.note_committed_head_link(cursor, &header);
            let carried = n42_h2_consensus::header_rules::decode_profile1_extra(&header.extra_data)
                .map_err(|err| err.to_string())
                .and_then(|extra| if extra.qc.is_empty() { Ok(None) } else { self.engine.decode_commit_qc_strict(&extra.qc).map(Some) });
            match carried {
                Ok(Some(qc)) => {
                    let parent = qc.block_hash == header.parent_hash;
                    if found.iter().all(|known| known.block_hash != qc.block_hash) {
                        found.push(qc);
                    }
                    if parent {
                        // Its own link, too.
                        self.note_el_links(header.parent_hash, header.number - 1, None).await;
                        return Self::commit_chain(unread);
                    }
                }
                Ok(None) => {}
                Err(err) => {
                    unread.get_or_insert_with(|| format!("the QC in the header of block {}: {err}", header.number));
                }
            }
            if known.contains(&cursor) {
                return Ok(HeadChain::Joined);
            }
            if header.number == 0 {
                return Err(format!("its chain leads down to {cursor}, not to the genesis block"));
            }
            cursor = header.parent_hash;
        }
        if found.is_empty() { Err(unread.unwrap_or_else(|| format!("no QC in its last {START_WALK} headers"))) } else { Self::commit_chain(unread) }
    }

    /// The end of [`Self::head_chain`] when a commit was found.
    fn commit_chain(unread: Option<String>) -> Result<HeadChain, String> {
        if let Some(why) = unread {
            error!(target: "n42.h2.node", why, "an unreadable header above the commit the execution layer's chain gives");
        }
        Ok(HeadChain::Commit)
    }

    /// The execution layer's head and what its chain says about commits.
    async fn read_layer(
        &mut self,
        known: &[B256],
        found: &mut Vec<QuorumCertificate>,
    ) -> (Option<u64>, Option<(u64, B256)>, Result<HeadChain, String>) {
        let layer = self.layer();
        let head = layer.ask(async { Ok(crate::settlement_start::read_el_head(&*layer.el).await) }).await;
        match head.unwrap_or_else(|| Err(n42_h2_execution::ElError::new("no answer in time"))) {
            Ok((0, hash)) => (Some(0), Some((0, hash)), Ok(HeadChain::Genesis)),
            Ok((number, hash)) => (Some(number), Some((number, hash)), self.head_chain(hash, known, found).await),
            // The layer's height alone decides "at block 0" (a layer that does
            // not serve its genesis block still reports its height).
            Err(err) => match layer.ask(layer.el.latest_block_number()).await.flatten() {
                Some(0) => (Some(0), None, Ok(HeadChain::Genesis)),
                number => (number, None, Err(format!("its head could not be read: {err}"))),
            },
        }
    }

    /// Whether a chain of the layer that could not be judged is still owed:
    /// at or below C no vote depends on it.
    const fn layer_owed(&self, number: Option<u64>) -> bool {
        match (self.engine.committed_head(), number) {
            (CommittedHead::Known { height, .. }, Some(number)) => number > height,
            _ => true,
        }
    }

    /// Takes genesis as C when the start's files allow it and the layer, at
    /// `number`, shows a chain without a commit.
    fn take_genesis(&mut self, rule: GenesisRule, number: Option<u64>) {
        if (rule.nothing_known || (rule.store_empty && number == Some(0)))
            && let Err(err) = self.engine.set_committed_head_genesis()
        {
            report_engine_error(&err, "committed-head genesis", &mut self.fatal);
        }
    }

    /// The start's look at the execution layer's chain once more.
    async fn look_at_layer_again(&mut self, now: std::time::Instant) {
        let Some(look) = self.committed_head_layer.take() else {
            return;
        };
        let known = match self.engine.committed_head() {
            CommittedHead::Known { hash, .. } => vec![hash],
            CommittedHead::Genesis | CommittedHead::Unavailable => Vec::new(),
        };
        let mut found = Vec::new();
        let (number, _, chain) = self.read_layer(&known, &mut found).await;
        for qc in &found {
            self.learn_commit(qc, "the execution layer's chain");
        }
        match chain {
            Ok(HeadChain::Genesis) => self.take_genesis(look.genesis, number),
            Err(why) if self.layer_owed(number) => {
                let pause = (look.pause * 2).min(LAYER_PAUSE_MAX);
                self.committed_head_layer = Some(LayerLook { why, next: now + pause, pause, ..look });
                return;
            }
            Ok(HeadChain::Commit | HeadChain::Joined) | Err(_) => {}
        }
        info!(target: "n42.h2.node", el_head = ?number, first_failure = look.why, "the execution layer's chain is judged now");
        if !self.check_committed_head_conflict()
            && let Err(err) = self.engine.recheck_committed_head_hold()
        {
            report_engine_error(&err, "committed-head hold", &mut self.fatal);
        }
    }

    /// Logs the committed head of the start once: when it is known AND the
    /// execution layer's chain was judged against it, so `pending=0` in this
    /// line means that nothing is left to wait for.
    fn say_committed_head(&mut self) {
        if self.committed_head_said || self.committed_head_layer.is_some() {
            return;
        }
        let pending = self.engine.committed_head_pending();
        match self.engine.committed_head() {
            CommittedHead::Unavailable => return,
            CommittedHead::Known { hash, height } => info!(target: "n42.h2.node", %hash, height, pending, "committed head at start"),
            head => info!(target: "n42.h2.node", ?head, pending, "committed head at start"),
        }
        self.committed_head_said = true;
    }

    /// Notes the links between the verified sources of a start and down from
    /// the lock's block, as far as the walk reaches below the highest one.
    /// What lies deeper is compared on the execution layer's chain
    /// ([`Self::settle_committed_head_aside`]).
    async fn link_sources(&mut self, sources: &[(&'static str, QuorumCertificate)]) {
        let layer = self.layer();
        let mut held = Vec::new();
        for (what, qc) in sources {
            if let Some(header) = layer.header(qc.block_hash).await {
                self.note_committed_head_link(qc.block_hash, &header);
            }
            match self.engine.header_link(&qc.block_hash).map(|(height, _)| height) {
                Some(height) => held.push((qc.block_hash, height)),
                None => error!(target: "n42.h2.node", source = what, view = qc.view, block = %qc.block_hash,
                    "a verified committed-head source whose header is not here: the lock covers it, it is fetched, and votes for blocks not shown to stand on it wait"),
            }
        }
        let top = held.iter().map(|(_, height)| *height).max().unwrap_or(0);
        let near = |height: &u64| top - *height <= START_WALK;
        let lowest = held.iter().map(|(_, height)| *height).filter(near).min().unwrap_or(0);
        for (hash, height) in held {
            if near(&height) {
                self.note_el_links(hash, lowest, None).await;
            }
        }
        // The lock's block (what a leader builds on and a proposal's parent
        // usually is): held by the execution layer across a restart, its link
        // is not in memory yet.
        let lock = self.engine.locked_qc().block_hash;
        if lock != B256::ZERO {
            self.note_el_links(lock, lowest, None).await;
        }
    }

    /// The height of the execution layer's head when it is an ancestor of the
    /// committed head by the links held, so committed too: a bundle start has
    /// the layer at the pivot and an anchor that certifies a block above it.
    fn head_below(&self, hash: B256, height: u64, el_head: Option<(u64, B256)>) -> Option<u64> {
        let (number, head) = el_head?;
        let steps = height.checked_sub(number).filter(|steps| *steps <= crate::cp1_anchor::MAX_ANCHOR_AHEAD)?;
        let below = (0..steps).try_fold(hash, |cursor, _| self.engine.linked_parent(&cursor))?;
        (below == head).then_some(number)
    }

    /// The committed chain is held up to `number`, known without a live
    /// commit: advertised and served from now on (sync standard 4.1). Only for
    /// a block a verified commit QC covers and the layer's chain holds.
    pub(super) fn learn_held_commit(&mut self, number: u64) {
        if number == 0
            || self.safety_halt.is_some()
            || self.sync_safety.halt().is_some()
            || self.committed_height.is_some_and(|known| known >= number)
        {
            return;
        }
        if self.committed_height.is_none() {
            info!(target: "n42.h2.node", number, "committed blocks held, known by a commit QC: this height is advertised and served");
        }
        self.transport.set_advertised_height(number);
        self.committed_height = Some(number);
        // The blocks up to here are proven: a pull no longer starts at them.
        // Whatever the layer may hold above is not.
        self.unproven_from = self.unproven_from.map(|from| from.max(number + 1));
    }

    /// At a start whose execution layer does not hold the placed commit's block:
    /// the highest verified commit of an earlier view, or set aside below it,
    /// that the layer's chain holds at a lower height is served up to until the
    /// layer holds the other. No vote, no commit and no pull goes by it.
    async fn learn_held_below_placed(&mut self, sources: &[(&'static str, QuorumCertificate)]) {
        let placed = self.engine.placed_commit().map(|(hash, height, qc)| (hash, height, qc.view));
        let Some((placed, top, view)) = placed.filter(|_| self.committed_height.is_none()) else {
            return;
        };
        let layer = self.layer();
        if layer.header(placed).await.is_some() {
            return;
        }
        let earlier = sources.iter().filter(|(_, qc)| qc.view < view).map(|(_, qc)| qc.block_hash);
        let lower: Vec<B256> = earlier.chain(self.engine.committed_head_aside().into_iter().map(|(hash, _)| hash)).collect();
        let mut held = None;
        for hash in lower {
            if let Some(header) = layer.header(hash).await
                && (held.map_or(0, |(_, height)| height) + 1..top).contains(&header.number)
                && !self.engine.beside_placed_chain(hash)
                && layer.canonical(header.number, hash).await
            {
                held = Some((hash, header.number));
            }
        }
        if let Some((block, held)) = held {
            info!(target: "n42.h2.node", held, %block, %placed, height = top,
                "the execution layer does not hold the last commit's block: the highest commit it holds below is advertised and served until it does");
            self.transport.set_advertised_height(held);
            self.held_below_placed = Some((block, held));
        }
    }

    /// Serves up to the placed commit once the execution layer's chain holds
    /// its block ([`Self::learn_held_below_placed`]).
    async fn serve_placed_once_held(&mut self) {
        let Some((placed, height, _)) = self.engine.placed_commit() else {
            return;
        };
        if self.committed_height.is_none_or(|known| known < height) {
            if !self.layer().canonical(height, placed).await {
                return;
            }
            self.learn_held_commit(height);
        }
        self.held_below_placed = None;
    }

    /// Seeds C at start from every verified source (module docs). Reads
    /// only: nothing is written here.
    pub(super) async fn start_committed_head(&mut self) {
        self.committed_head_started = true;
        // Also on a halted start: what is served goes by it.
        self.restore_placed_commit().await;
        if !self.engine.committed_head_rule_active() || self.safety_halt.is_some() {
            return;
        }
        let mut sources: Vec<(&'static str, QuorumCertificate)> = Vec::new();
        let record = self.start_record;
        let mut marker_file = false;
        let mut store_empty = !record.anchor_file
            && !record.lost
            && self.engine.current_view() <= 1
            && self.engine.last_committed_qc().view == 0
            && self.engine.last_voted_view() == 0
            && self.engine.last_commit_voted_view() == 0;
        if let Some(path) = self.committed_head_file.clone() {
            match committed_head_marker::read(&path) {
                Ok(None) => {}
                Ok(Some(marker)) => {
                    (store_empty, marker_file) = (false, true);
                    match self.engine.decode_commit_qc_strict(&marker.qc) {
                        Ok(qc) if qc.block_hash == marker.hash => sources.push(("marker", qc)),
                        Ok(qc) => error!(target: "n42.h2.node", path = %path.display(), marker = %marker.hash, names = %qc.block_hash,
                            "committed-head marker: its QC names another block; not a source"),
                        Err(err) => error!(target: "n42.h2.node", path = %path.display(), %err,
                            "committed-head marker: its QC does not verify; not a source"),
                    }
                }
                Err(err) => {
                    (store_empty, marker_file) = (false, true);
                    error!(target: "n42.h2.node", %err, "committed-head marker unreadable; not a source");
                }
            }
        }
        let mut first_commit = None;
        match self.committed_head_file.as_deref().map(|path| self.kept_first_commit(path)) {
            Some(Ok(Some(kept))) => {
                (store_empty, marker_file) = (false, true);
                sources.push(("first-commit", kept.1.1.clone()));
                first_commit = Some(kept);
            }
            Some(Err(err)) => {
                (store_empty, marker_file) = (false, true);
                self.first_commit_damaged = true;
                error!(target: "n42.h2.node", %err, "the record of the first commit is unreadable or does not verify; not a source, and what it held is not compared further: keep the file and report it");
            }
            _ => {}
        }
        let checkpoint = self.engine.last_committed_qc().clone();
        let committed_view = checkpoint.view;
        if committed_view > 0 {
            // Checked once at load (`check_restored_commit`); a checkpoint
            // QC that failed is no source and never reaches sync safety.
            self.check_restored_commit();
            let verdict = match &self.restored_commit_check {
                Some(Some((checked, verdict))) if *checked == checkpoint => verdict.clone(),
                _ => self.engine.verify_commit_qc_strict(&checkpoint),
            };
            match verdict {
                Ok(()) => sources.push(("checkpoint", checkpoint)),
                Err(err) => error!(target: "n42.h2.node", view = checkpoint.view, %err,
                    "the checkpoint's last committed QC does not verify; not a committed-head source"),
            }
        }
        // A lock that is a CommitQC: a commit the vote record holds, though it
        // may never have reached the marker or a checkpoint.
        // Of several locks and of the entry record too the lower ones: a
        // PrepareQC is no commit and is left out.
        let recorded = std::mem::take(&mut self.recorded_locks).into_iter().map(|qc| ("recorded-lock", qc));
        let entries = self.engine.restored_entry_commits().iter().map(|qc| ("entry-record", qc.clone()));
        for (what, qc) in std::iter::once(("vote-record", self.engine.locked_qc().clone())).chain(recorded).chain(entries).collect::<Vec<_>>() {
            if qc.view > 0 && sources.iter().all(|(_, known)| known.block_hash != qc.block_hash) && self.engine.verify_commit_qc_strict(&qc).is_ok() {
                sources.push((what, qc));
            }
        }
        let anchor = self.start_anchor.take();
        let no_anchor = anchor.is_none() && !record.anchor_file;
        if let Some((qc, headers)) = anchor {
            store_empty = false;
            for (hash, header) in &headers {
                if header.hash_slow() == *hash
                    && let Err(err) = self.engine.note_header_link(*hash, header.number, header.parent_hash)
                {
                    report_engine_error(&err, "committed-head link", &mut self.fatal);
                }
            }
            match self.engine.verify_commit_qc_strict(&qc) {
                Ok(()) => sources.push(("cp1-anchor", qc)),
                Err(err) => error!(target: "n42.h2.node", %err, "the CP1 anchor QC does not verify; not a committed-head source"),
            }
        }
        // The layer may be far above the files (a stop right after a pull):
        // the commit its chain carries is a source like them. A commit found
        // there counts beside an unreadable file; genesis needs every one of
        // these to be in order. A leader may have built on block 1, so at a
        // restart before the first commit the layer's head can be above it.
        let genesis = GenesisRule {
            nothing_known: record.intact && !record.lost && !marker_file && no_anchor && committed_view == 0,
            store_empty,
        };
        let known: Vec<B256> = sources.iter().map(|(_, qc)| qc.block_hash).collect();
        let mut found = Vec::new();
        let (el_number, el_head, chain) = self.read_layer(&known, &mut found).await;
        sources.extend(found.into_iter().map(|qc| ("el-chain-qc", qc)));
        let (mut no_commit, mut unread) = (false, None);
        match chain {
            Ok(HeadChain::Genesis) => no_commit = true,
            Ok(HeadChain::Commit | HeadChain::Joined) => {}
            Err(why) => unread = Some(why),
        }
        // The lock's block carries the commit of a close ancestor.
        let lock = self.engine.locked_qc().block_hash;
        if lock != B256::ZERO
            && let Some(header) = self.layer().header(lock).await
            && let Some(qc) = self.header_commit(&header)
        {
            sources.push(("lock-header-qc", qc));
        }
        self.link_sources(&sources).await;
        if !marker_file && self.engine.placed_commit().is_none() {
            let of = |name| sources.iter().find(|(what, _)| *what == name).map(|(_, qc)| qc.clone());
            self.start_commits_apart = !self.take_start_commit(of("cp1-anchor"), of("checkpoint")).await;
        }
        // The lowest first, as they were certified: a higher one is placed only
        // where its headers hold the lower ones.
        sources.sort_by_key(|(_, qc)| qc.view);
        for (what, qc) in &sources {
            info!(target: "n42.h2.node", source = what, view = qc.view, block = %qc.block_hash, "committed-head source verified");
            if let Err(err) = self.engine.note_verified_commit(qc.block_hash, qc.clone()) {
                report_engine_error(&err, "committed-head source", &mut self.fatal);
            }
        }
        self.settle_committed_head_aside().await;
        self.engine.show_placed_commit();
        self.join_passed_commits().await;
        self.engine.check_lock_against_committed_head();
        // One the run before had not carried out is, once it is placed.
        let waits = |qc: &&QuorumCertificate| {
            !self.engine.on_placed_chain(qc.block_hash) || (self.restored_waiting && self.driver.head() != qc.block_hash)
        };
        if let Some(last) = self.engine.trusted_last_committed_qc().filter(waits).cloned() {
            self.hold_commit(last);
        }
        if let Some((record, compared)) = first_commit {
            info!(target: "n42.h2.node", commit = %compared.0.0, locks = compared.2.len(), "an earlier run's first commit and its locks: compared further");
            self.engine.resume_first_commit(compared);
            self.first_commit_kept = Some(record);
        }
        if sources.is_empty() && no_commit {
            self.take_genesis(genesis, el_number);
        }
        if let Some(why) = unread.filter(|_| self.layer_owed(el_number)) {
            error!(target: "n42.h2.node", el_head = ?el_number, why, head = ?self.engine.committed_head(),
                "the execution layer's chain could not be judged against the committed head: votes on it wait, it is asked again");
            self.committed_head_layer =
                Some(LayerLook { why, genesis, next: std::time::Instant::now() + LOOK_EVERY, pause: LOOK_EVERY });
        }
        if self.engine.committed_head() == CommittedHead::Unavailable {
            warn!(target: "n42.h2.node", el_head = ?el_number, store_empty, vote_record = record.intact, record_lost = record.lost, marker_file,
                anchor_file = record.anchor_file, waiting = self.engine.committed_head_pending(),
                "no verified committed head: this node votes and proposes nothing until a verified commit, old or new, agrees with its lock; it asks its peers");
        }
        if self.check_committed_head_conflict() {
            return;
        }
        // The lock is never below a commit this node holds the QC of.
        if let Some((what, qc)) = sources.last().filter(|(_, qc)| qc.view > self.engine.locked_qc().view).cloned() {
            self.adopt_fetched_qc(&qc, what, Some(super::SYNC_ANCHOR_DOMAIN));
        }
        if self.engine.committed_head() == CommittedHead::Unavailable
            && let Err(lock) = self.engine.await_first_commit()
        {
            error!(target: "n42.h2.node", view = lock.view, block = %lock.block_hash,
                "the restored lock does not verify against the validator set of its view; it still binds, and proves nothing");
        }
        if !marker_file && !self.start_commits_apart {
            self.write_start_marker();
        }
        let lock = self.engine.locked_qc();
        self.committed_head_lock = Some(HeadWalk::new(lock.block_hash, lock.view));
        self.committed_head_withheld = self.engine.withheld_entry_qc().map(|qc| HeadWalk::new(qc.block_hash, qc.view));
        self.say_committed_head();
        self.say_unmet_commit();
        if let CommittedHead::Known { hash, height } = self.engine.committed_head() {
            let aside = self.engine.committed_head_aside().len();
            if aside > 0 {
                warn!(target: "n42.h2.node", aside, "lower committed-head sources not joined to the highest one: only one above the last commit placed holds votes, until the headers decide");
            }
            // The sync importer's record checks against it too, and a pull
            // takes it as an anchor: whichever peer serves the block, this
            // node holds its certificate already.
            if let Some((_, qc)) = sources.iter().find(|(_, qc)| qc.block_hash == hash) {
                let mut events = Vec::new();
                self.sync_note_commit(Some(height), qc, &mut events);
            }
            let held = self.layer().canonical(height, hash).await;
            let below = || self.head_below(hash, height, el_head).zip(el_head.map(|(_, head)| head));
            if let Some((number, block)) = if held { Some((height, hash)) } else { below() }
                && self.engine.placed_covers(block)
            {
                self.learn_held_commit(number);
            }
        }
        self.learn_held_below_placed(&sources).await;
    }
}
