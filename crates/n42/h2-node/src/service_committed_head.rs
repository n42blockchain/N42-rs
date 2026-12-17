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
        let written = n42_h2_consensus::wire_bridge::qc_to_wire(commit_qc)
            .map_err(|err| err.to_string())
            .and_then(|wire| n42_h2_wire::h2_wire::encode_h2_qc(&wire).map_err(|err| err.to_string()))
            .and_then(|qc| {
                let marker = Marker { hash: block_hash, height: self.block_numbers.get(&block_hash).copied(), qc };
                committed_head_marker::write(&path, &marker).map_err(|err| err.to_string())
            });
        let blocked = written.is_err();
        if let Err(err) = &written {
            error!(target: "n42.h2.node", path = %path.display(), %err, ?block_hash, view = commit_qc.view,
                "could not write the committed-head marker; no vote or proposal until a write succeeds, the commit is not finalised");
        }
        if let Err(err) = self.engine.set_committed_head_write_blocked(blocked) {
            report_engine_error(&err, "committed-head marker", &mut self.fatal);
        }
        !blocked
    }

    /// The header of `hash` from the execution layer, when it hashes to it.
    async fn el_header(el: std::sync::Arc<E>, hash: B256) -> Option<Header> {
        let block = el.block_by_hash(hash).await.ok().flatten()?;
        (block.header.hash_slow() == hash).then_some(block.header)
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
            match self.engine.verify_commit_qc_strict(&checkpoint) {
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
                // The sync importer's record checks against it too.
                if let Some((_, qc)) = sources.iter().find(|(_, qc)| qc.block_hash == hash)
                    && let Err(halt) = self.sync_safety.note_committed(Some(height), qc)
                {
                    let mut events = Vec::new();
                    self.halt_sync(halt, &mut events);
                }
            }
            head => info!(target: "n42.h2.node", ?head, pending = self.engine.committed_head_pending(), "committed head at start"),
        }
    }
}
