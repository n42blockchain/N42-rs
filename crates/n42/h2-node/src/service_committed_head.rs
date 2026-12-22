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
//! - at start, only when none of those exists: the `CommitQC` embedded in the
//!   execution layer's head header (the block it certifies, reached by
//!   hash-checked parent links; the head itself is only the transport);
//! - while pulling: a block authenticated below a verified sync anchor.
//!
//! C = genesis only on a truly empty store (no marker, no checkpoint view,
//! no vote, no anchor) whose execution layer is at block 0; otherwise with
//! no verified source C is unavailable and every endorsement waits.
//! Different heights on one chain are normal; two verified commits where
//! neither is an ancestor of the other are a conflict and halt
//! (`safety-halt.json` first); an undecidable relation waits.
//!
//! Exactly two marker writers: [`H2Service::commit_committed_head`] and
//! `n42-init-snapshot` (a verified bundle anchor). Start-up only reads.

use alloy_primitives::B256;
use n42_h2_consensus::committed_head_marker::{self, Marker};
use n42_h2_consensus::CommittedHead;
use n42_h2_execution::ExecutionLayer;
use n42_h2_primitives::consensus::QuorumCertificate;
use tracing::{error, info, warn};

use super::{report_engine_error, H2Service, Header};
use crate::sync_safety::{Certified, HaltKind, Origin, SyncHalt};

/// How far start-up walks the execution layer's parent links (from a
/// source down to a lower one, or from the head to the block its QC
/// certifies).
const START_WALK: u64 = 1280;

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
        if let Err(err) = self.engine.note_verified_commit(block_hash, qc) {
            report_engine_error(&err, "committed-head sync anchor", &mut self.fatal);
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
                number: Some(conflict.head.1),
                qc: conflict.head_qc.unwrap_or_else(QuorumCertificate::genesis),
                origin: Origin::Committed,
            },
            second: Certified {
                hash: conflict.other.0,
                number: Some(conflict.other.1),
                qc: conflict.other_qc,
                origin: Origin::Committed,
            },
        };
        let height = conflict.head.1.min(conflict.other.1);
        self.enter_safety_halt(&halt, "committed-head", Some(height));
        true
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
        if self.check_committed_head_conflict() {
            return false;
        }
        let Some(path) = self.committed_head_file.clone() else {
            return true;
        };
        // Nothing placed yet (genesis, or the first commit still pending):
        // the existing marker stays; the commit's QC reaches the checkpoint.
        let (CommittedHead::Known { hash, height }, Some(qc)) =
            (self.engine.committed_head(), self.engine.committed_head_qc().cloned())
        else {
            return true;
        };
        if hash != block_hash {
            warn!(target: "n42.h2.node", committed = ?block_hash, view = commit_qc.view, head = %hash, height,
                pending = self.engine.committed_head_pending(),
                "a commit not yet placed against the committed head (a header link missing): the marker keeps the placed head");
        }
        if self.committed_head_marker_written == Some(hash) && !self.engine.committed_head_write_blocked() {
            return true;
        }
        let written = n42_h2_consensus::wire_bridge::qc_to_wire(&qc)
            .map_err(|err| err.to_string())
            .and_then(|wire| n42_h2_wire::h2_wire::encode_h2_qc(&wire).map_err(|err| err.to_string()))
            .and_then(|qc| {
                let marker = Marker { hash, height: Some(height), qc };
                committed_head_marker::write(&path, &marker).map_err(|err| err.to_string())
            });
        let blocked = written.is_err();
        match &written {
            Err(err) => error!(target: "n42.h2.node", path = %path.display(), %err, ?hash, height, view = qc.view,
                "could not write the committed-head marker; no vote or proposal until a write succeeds, the commit is not finalised"),
            Ok(()) => self.committed_head_marker_written = Some(hash),
        }
        if let Err(err) = self.engine.set_committed_head_write_blocked(blocked) {
            report_engine_error(&err, "committed-head marker", &mut self.fatal);
        }
        !blocked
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
        let waiting = head == CommittedHead::Unavailable || !pending.is_empty() || self.engine.committed_head_write_blocked();
        if !waiting {
            if self.committed_head_wait.take().is_some() {
                metrics::gauge!(crate::ops::METRIC_COMMITTED_HEAD_WAIT_SECONDS).set(0.0);
            }
            return false;
        }
        let (since, reported) = *self.committed_head_wait.get_or_insert((now, None));
        let waited = now.saturating_duration_since(since);
        metrics::gauge!(crate::ops::METRIC_COMMITTED_HEAD_WAIT_SECONDS).set(waited.as_secs_f64());
        if waited < CH_WAIT_ALERT || reported.is_some_and(|at| now.saturating_duration_since(at) < CH_WAIT_ALERT) {
            return false;
        }
        self.committed_head_wait = Some((since, Some(now)));
        error!(target: "n42.h2.node", waited_s = waited.as_secs(), ?head, ?pending,
            write_blocked = self.engine.committed_head_write_blocked(),
            "no vote or proposal: every endorsement waits on the committed head (unavailable, a verified commit whose header links never arrived, or a failed marker write)");
        true
    }

    /// The header of `hash` from the execution layer, when it hashes to it.
    async fn el_header(el: std::sync::Arc<E>, hash: B256) -> Option<Header> {
        let block = el.block_by_hash(hash).await.ok().flatten()?;
        (block.header.hash_slow() == hash).then_some(block.header)
    }

    /// Whether the execution layer's chain has `hash` at `number`: what it
    /// serves by number, not only by hash.
    pub(super) async fn el_canonical(el: &std::sync::Arc<E>, number: u64, hash: B256) -> bool {
        matches!(el.block_by_number(number).await, Ok(Some(block)) if block.header.hash_slow() == hash)
    }

    /// Notes the hash-checked links from `from` down to height `down_to` or
    /// the block `stop_at` (at most [`START_WALK`] steps), stopping at the
    /// first block the execution layer does not hold.
    async fn note_el_links(&mut self, from: B256, down_to: u64, stop_at: Option<B256>) -> Option<u64> {
        let mut cursor = from;
        let mut top = None;
        for _ in 0..=START_WALK {
            let header = Self::el_header(self.driver.execution_layer_arc(), cursor).await?;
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
    /// again after a second.
    pub(super) async fn fill_committed_head_links(&mut self) {
        if !self.engine.committed_head_rule_active() || self.safety_halt.is_some() {
            return;
        }
        for _ in 0..64 {
            let Some(missing) = self.engine.committed_head_missing_link() else {
                return;
            };
            if self
                .committed_head_link_miss
                .is_some_and(|(hash, at)| hash == missing && at.elapsed() < std::time::Duration::from_secs(1))
            {
                return;
            }
            let header = match self.block_headers.get(&missing).cloned() {
                Some(header) => Some(header),
                None => Self::el_header(self.driver.execution_layer_arc(), missing).await,
            };
            match header {
                Some(header) => self.note_committed_head_link(missing, &header),
                None => {
                    self.committed_head_link_miss = Some((missing, std::time::Instant::now()));
                    return;
                }
            }
            if self.engine.committed_head_missing_link() == Some(missing) {
                self.committed_head_link_miss = Some((missing, std::time::Instant::now()));
                return;
            }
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
    }

    /// Seeds C at start from every verified source (module docs). Reads
    /// only: nothing is written here.
    pub(super) async fn start_committed_head(&mut self) {
        self.committed_head_started = true;
        if !self.engine.committed_head_rule_active() || self.safety_halt.is_some() {
            return;
        }
        let mut sources: Vec<(&'static str, QuorumCertificate)> = Vec::new();
        let mut store_empty = self.engine.current_view() <= 1
            && self.engine.last_committed_qc().view == 0
            && self.engine.last_voted_view() == 0
            && self.engine.last_commit_voted_view() == 0;
        if let Some(path) = self.committed_head_file.clone() {
            match committed_head_marker::read(&path) {
                Ok(None) => {}
                Ok(Some(marker)) => {
                    store_empty = false;
                    match self.engine.decode_commit_qc_strict(&marker.qc) {
                        Ok(qc) if qc.block_hash == marker.hash => sources.push(("marker", qc)),
                        Ok(qc) => error!(target: "n42.h2.node", path = %path.display(), marker = %marker.hash, names = %qc.block_hash,
                            "committed-head marker: its QC names another block; not a source"),
                        Err(err) => error!(target: "n42.h2.node", path = %path.display(), %err,
                            "committed-head marker: its QC does not verify; not a source"),
                    }
                }
                Err(err) => {
                    store_empty = false;
                    error!(target: "n42.h2.node", %err, "committed-head marker unreadable; not a source");
                }
            }
        }
        let checkpoint = self.engine.last_committed_qc().clone();
        if checkpoint.view > 0 {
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
        if let Some((qc, headers)) = self.start_anchor.take() {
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
        let el = self.driver.execution_layer_arc();
        let el_head = crate::settlement_start::read_el_head(&*el).await.ok();
        // The layer's height alone decides "at block 0" (a layer that does
        // not serve its genesis block still reports its height).
        let el_number = match el_head {
            Some((number, _)) => Some(number),
            None => el.latest_block_number().await.ok().flatten(),
        };
        if sources.is_empty()
            && let Some((number, head)) = el_head
            && number > 0
            && let Some(header) = Self::el_header(self.driver.execution_layer_arc(), head).await
        {
            match n42_h2_consensus::header_rules::decode_profile1_extra(&header.extra_data)
                .map_err(|err| err.to_string())
                .and_then(|extra| {
                    if extra.qc.is_empty() {
                        Err("the head header carries no QC".to_owned())
                    } else {
                        self.engine.decode_commit_qc_strict(&extra.qc)
                    }
                }) {
                Ok(qc) => {
                    // C is the block the QC certifies, reached from the head
                    // by hash-checked parent links.
                    self.note_el_links(head, 0, Some(qc.block_hash)).await;
                    sources.push(("el-head-qc", qc));
                }
                Err(err) => warn!(target: "n42.h2.node", number, %err, "the execution layer's head carries no verified CommitQC"),
            }
        }
        // Heights and the links between the sources, from the execution
        // layer (hash-checked).
        let mut heights = Vec::new();
        for (_, qc) in &sources {
            if let Some(header) = Self::el_header(self.driver.execution_layer_arc(), qc.block_hash).await {
                heights.push(header.number);
            }
        }
        if let Some(&lowest) = heights.iter().min() {
            for (_, qc) in sources.clone() {
                self.note_el_links(qc.block_hash, lowest, None).await;
            }
        }
        // The lock's block (what a leader builds on and a proposal's parent
        // usually is), down to the lowest source: held by the execution
        // layer across a restart, its link is not in memory yet.
        let lock = self.engine.locked_qc().block_hash;
        if lock != B256::ZERO {
            let down_to = heights.iter().min().copied().unwrap_or(0);
            self.note_el_links(lock, down_to, None).await;
        }
        for (what, qc) in &sources {
            info!(target: "n42.h2.node", source = what, view = qc.view, block = %qc.block_hash, "committed-head source verified");
            if let Err(err) = self.engine.note_verified_commit(qc.block_hash, qc.clone()) {
                report_engine_error(&err, "committed-head source", &mut self.fatal);
            }
        }
        if sources.is_empty() {
            if store_empty && el_number == Some(0) {
                if let Err(err) = self.engine.set_committed_head_genesis() {
                    report_engine_error(&err, "committed-head genesis", &mut self.fatal);
                }
            } else {
                warn!(target: "n42.h2.node", el_head = ?el_number, store_empty,
                    "no verified committed head: this node votes and proposes nothing until a verified commit sets it");
            }
        }
        if self.check_committed_head_conflict() {
            return;
        }
        match self.engine.committed_head() {
            CommittedHead::Known { hash, height } => {
                info!(target: "n42.h2.node", %hash, height, pending = self.engine.committed_head_pending(), "committed head at start");
                // The sync importer's record checks against it too, and a pull
                // takes it as an anchor: whichever peer serves the block, this
                // node holds its certificate already.
                if let Some((_, qc)) = sources.iter().find(|(_, qc)| qc.block_hash == hash) {
                    let mut events = Vec::new();
                    self.sync_note_commit(Some(height), qc, &mut events);
                }
                let held = Self::el_canonical(&self.driver.execution_layer_arc(), height, hash).await;
                if let Some(number) = if held { Some(height) } else { self.head_below(hash, height, el_head) } {
                    self.learn_held_commit(number);
                }
            }
            head => info!(target: "n42.h2.node", ?head, pending = self.engine.committed_head_pending(), "committed head at start"),
        }
    }
}
