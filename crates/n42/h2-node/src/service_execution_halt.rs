// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The execution halt in the running node ([`crate::execution_halt`]).
//!
//! It stops the signatures alone: the node imports and follows on, and enters
//! the safety halt as any other. It is entered beside a halt of another kind,
//! whose reason the engine keeps; beside a safety halt it is not entered, since
//! nothing is committed there any more.
//!
//! While it stands the node adds to the record what it learns of the block: its
//! commit certificate, its height, and that the execution layer has executed it.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use tracing::{error, info};

use alloy_primitives::B256;
use n42_h2_primitives::consensus::QuorumCertificate;

use super::{H2Service, OwnRefusal, EXECUTED_AGO_DEADLINE};
use crate::execution_halt::{self, RefusedCommit, HALT_FILE, LINE_HALTED, REASON, RECORD_FILE};
use n42_h2_execution::ExecutionLayer;

/// How the files are written ([`execution_halt::persist`]; a test swaps in one
/// that fails).
pub(super) type Persist = fn(&Path, &RefusedCommit) -> std::io::Result<()>;

/// The least time between two looks at what is known of the block. The execution
/// layer remembers its last few thousand executions.
pub(super) const LOOK_EVERY: Duration = Duration::from_secs(1);

/// The halt of this process, if there is one.
#[derive(Debug)]
pub(super) struct Halted {
    /// The block, or why it is not known.
    block: String,
    /// What is not on the disk yet, the next try and the tries that failed.
    unpersisted: Option<(Box<RefusedCommit>, Instant, u32)>,
    /// When the halt's line was last written.
    logged: Option<Instant>,
    /// The halt file is not written yet; else only the record is.
    whole: bool,
    /// The record, where there is one.
    refused: Option<Box<RefusedCommit>>,
    /// Only an execution that ended after this counts: when this process entered
    /// the halt or found it, or the layer last refused the block.
    since: Instant,
    /// The refused commits of the driver that were looked at.
    refusals: u64,
    /// When the block was last looked at.
    looked: Option<Instant>,
}

impl<E: ExecutionLayer> H2Service<E> {
    /// Whether this node is halted on a committed block that its execution layer
    /// refused.
    pub const fn execution_halted(&self) -> bool {
        self.execution_halt.is_some()
    }

    /// Where the files lie: beside the safety halt's.
    fn execution_halt_dir(&self) -> Option<PathBuf> {
        self.safety_halt_file.as_deref().and_then(Path::parent).map(Path::to_owned)
    }

    /// Before the first step: a halt that the directory holds goes on, whatever
    /// `N42_HALT_ON_COMMIT_INVALID` says of new ones.
    pub(super) fn read_execution_halt(&mut self) {
        let Some(dir) = self.execution_halt_dir().filter(|dir| execution_halt::stands(dir)) else { return };
        let refused = execution_halt::refused(&dir, &self.halt_holder());
        let block = match &refused {
            Ok(refused) => format!("{} at height {:?}: {}", refused.block, refused.number, refused.reason),
            Err(why) => {
                error!(target: "n42.h2.node", dir = %dir.display(), %why,
                    "{LINE_HALTED} the files of the halt cannot be read or name no block of this validator; this node is halted all the \
                     same. Operator: move nothing and report it (docs/OPERATOR_FAULTS.md, section 2)");
                format!("not known: {why}")
            }
        };
        let refused = refused.ok().map(Box::new);
        self.execution_halt = Some(Halted { block, unpersisted: None, logged: None, whole: false, refused, since: Instant::now(), refusals: 0, looked: None });
        self.stop_signatures();
        self.log_execution_halt();
    }

    /// Enters the halt: in memory at once, then on the disk.
    pub(super) fn enter_execution_halt(&mut self, refused: RefusedCommit) {
        if self.execution_halt.is_some() {
            return;
        }
        self.halt_on(refused);
        self.stop_signatures();
        self.persist_execution_halt();
    }

    /// The halt is on this block from now on.
    fn halt_on(&mut self, refused: RefusedCommit) {
        let block = format!("{} at height {:?}: {}", refused.block, refused.number, refused.reason);
        let refused = Box::new(refused);
        let unpersisted = self.execution_halt_dir().map(|_| (refused.clone(), Instant::now(), 0));
        let refusals = self.driver.commits_refused();
        self.execution_halt = Some(Halted {
            block,
            unpersisted,
            logged: None,
            whole: true,
            refused: Some(refused),
            since: Instant::now(),
            refusals,
            looked: None,
        });
    }

    /// Looks whether the execution layer has refused a committed block again while
    /// the node is halted. Where it is the block of the halt, an execution before
    /// that shows nothing any more, and a note of one is taken back. Another block
    /// takes its place once the first one has been executed; until then it may be
    /// refused for the first one's sake.
    pub(super) fn renew_execution_halt(&mut self) {
        let Some(halted) = &self.execution_halt else { return };
        let Some(held) = &halted.refused else { return };
        let (block, since, executed) = (held.block, halted.since, held.executed_at_ms.is_some());
        let refusals = self.driver.commits_refused();
        let refused = if refusals > halted.refusals { self.driver.last_commit_refusal() } else { None };
        let refused = refused.map(|refusal| (refusal.block_hash, refusal.number, refusal.validation_error.clone(), false));
        // One of this block goes before one of another.
        let own = self.committed_own_refusals().filter(|refused| refused.now == OwnRefusal::Stands && refused.at > since);
        let own = own.max_by_key(|refused| refused.block_hash == block);
        let own = own.map(|refused| (refused.block_hash, refused.number, refused.reason.clone(), true));
        let Some(halted) = self.execution_halt.as_mut() else { return };
        halted.refusals = refusals;
        let again = [&refused, &own].into_iter().flatten().any(|refused| refused.0 == block);
        if again {
            halted.since = Instant::now();
            if executed && let Some(held) = halted.refused.as_mut() {
                held.executed_at_ms = None;
                error!(target: "n42.h2.node", %block, "{LINE_HALTED} the execution layer has refused the block again after it had executed it");
                self.note_execution_halt();
            }
        } else if executed && let Some((block, number, reason, own_block)) = refused.or(own) {
            let number = number.or_else(|| self.known_height(&block));
            let next = self.refused_commit(block, number, reason, own_block);
            self.halt_on(next);
            self.log_execution_halt();
            self.persist_execution_halt();
        }
    }

    /// Has what the record holds now written, where there is a directory.
    fn note_execution_halt(&mut self) {
        let dir = self.execution_halt_dir().is_some();
        if let Some(halted) = self.execution_halt.as_mut().filter(|_| dir) {
            halted.unpersisted = halted.refused.clone().map(|refused| (refused, Instant::now(), 0));
            self.persist_execution_halt();
        }
    }

    /// Adds to the record what is known of the block by now: its certificate and its
    /// height where they are missing, and that the execution layer has executed it.
    /// That ends nothing here: the halt file is moved by people, and the next start
    /// goes by the note.
    pub(super) async fn look_at_execution_halt(&mut self) {
        let Some(halted) = self.execution_halt.as_mut() else { return };
        let now = Instant::now();
        if halted.looked.is_some_and(|at| now < at + LOOK_EVERY) {
            return;
        }
        halted.looked = Some(now);
        let since = halted.since;
        let Some(held) = halted.refused.clone() else { return };
        let mut next = held.clone();
        next.commit_qc = next.commit_qc.or_else(|| self.commit_certificate_of(held.block));
        next.number = next.number.or_else(|| self.known_height(&held.block));
        if next.executed_at_ms.is_none() && self.layer_executed_after(held.block, since).await {
            next.executed_at_ms = Some(crate::safety_halt::now_ms());
            info!(target: "n42.h2.node", block = %held.block, height = ?next.number,
                "this execution layer has executed the block that it had refused, with the committed result; the halt stands until people end it \
                 (docs/OPERATOR_FAULTS.md, section 2)");
        }
        if next != held {
            if let Some(halted) = self.execution_halt.as_mut() {
                halted.refused = Some(next);
            }
            self.note_execution_halt();
        }
    }

    /// Whether the execution layer says that it has executed `block` itself after
    /// `since`; no answer in time is a no.
    pub(super) fn layer_executed_after(&self, block: B256, since: Instant) -> impl Future<Output = bool> + Send + use<E> {
        let el = self.driver.execution_layer_arc();
        async move {
            let asked = execution_halt::executed_after(&*el, block, since);
            matches!(tokio::time::timeout(EXECUTED_AGO_DEADLINE, asked).await, Ok(Ok(true)))
        }
    }

    /// The verified commit certificate that names `block` itself, if one is held:
    /// this node's last commit, or one of the last live ones.
    pub(super) fn commit_certificate_of(&self, block: B256) -> Option<QuorumCertificate> {
        let last = self.engine.trusted_last_committed_qc();
        last.into_iter().chain(self.recent_commit_qcs.iter().rev()).find(|qc| qc.block_hash == block).cloned()
    }

    fn stop_signatures(&mut self) {
        self.engine.listen_while_halted(None);
        self.engine.halt_voting(REASON);
        self.driver.discard_prepared();
        metrics::gauge!(super::METRIC_VOTING_HALTED, "reason" => REASON).set(1.0);
    }

    /// When the write that failed is tried again.
    pub(super) fn execution_halt_retry_at(&self) -> Option<Instant> {
        self.execution_halt.as_ref()?.unpersisted.as_ref().map(|(_, at, _)| *at)
    }

    /// Tries it again, when due.
    pub(super) fn retry_execution_halt_persist(&mut self) {
        if self.execution_halt_retry_at().is_some_and(|at| at <= Instant::now()) {
            self.persist_execution_halt();
        }
    }

    /// Writes what is not on the disk yet; `false` if that failed. The node is
    /// halted either way and stays up, as with the safety halt.
    pub(super) fn persist_execution_halt(&mut self) -> bool {
        let Some(dir) = self.execution_halt_dir() else { return true };
        let Some(halted) = self.execution_halt.as_mut() else { return true };
        let Some((refused, _, failures)) = halted.unpersisted.take() else { return true };
        let write = if halted.whole { self.execution_halt_persist } else { execution_halt::note };
        match write(&dir, &refused) {
            Ok(()) => {
                halted.whole = false;
                info!(target: "n42.h2.node", dir = %dir.display(), failures, "the execution halt is written; the node stays halted");
                true
            }
            Err(err) => {
                let failures = failures + 1;
                error!(target: "n42.h2.node", dir = %dir.display(), %err, failures,
                    "could not write the execution halt; this node is halted and signs nothing, the write is tried again. Operator: do \
                     not restart this validator; fix the datadir's disk, copy the log and report");
                halted.unpersisted = Some((refused, Instant::now() + self.halt_persist_retry, failures));
                false
            }
        }
    }

    /// Once a minute while the halt stands.
    pub(super) fn log_execution_halt(&mut self) {
        let Some(halted) = self.execution_halt.as_mut() else { return };
        if halted.logged.is_some_and(|at| at.elapsed() < crate::safety_halt::HALT_LOG_EVERY) {
            return;
        }
        halted.logged = Some(Instant::now());
        error!(target: "n42.h2.node", block = %halted.block,
            "{LINE_HALTED} this node's execution layer refused a committed block. It signs nothing and follows on, also after a restart, \
             for as long as {HALT_FILE} or {RECORD_FILE} is there. Operator: move nothing and report the block \
             (docs/OPERATOR_FAULTS.md, section 2)");
    }

    /// Test hook: how the files are written.
    #[cfg(test)]
    pub(crate) fn with_execution_halt_persist_for_tests(mut self, persist: Persist) -> Self {
        self.execution_halt_persist = persist;
        self
    }
}
