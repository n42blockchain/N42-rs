// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The execution halt in the running node ([`crate::execution_halt`]).
//!
//! It stops the signatures alone: the node imports and follows on, and enters
//! the safety halt as any other. It is entered beside a halt of another kind,
//! whose reason the engine keeps; beside a safety halt it is not entered, since
//! nothing is committed there any more.

use std::path::{Path, PathBuf};
use std::time::Instant;

use tracing::{error, info};

use super::H2Service;
use crate::execution_halt::{self, RefusedCommit, HALT_FILE, LINE_HALTED, REASON, RECORD_FILE};
use n42_h2_execution::ExecutionLayer;

/// How the files are written ([`execution_halt::persist`]; a test swaps in one
/// that fails).
pub(super) type Persist = fn(&Path, &RefusedCommit) -> std::io::Result<()>;

/// The halt of this process, if there is one.
#[derive(Debug)]
pub(super) struct Halted {
    /// The block, or why it is not known.
    block: String,
    /// What is not on the disk yet, the next try and the tries that failed.
    unpersisted: Option<(Box<RefusedCommit>, Instant, u32)>,
    /// When the halt's line was last written.
    logged: Option<Instant>,
    /// The record, where there is one, and how many refusals of this process it
    /// covers.
    refused: Option<Box<RefusedCommit>>,
    refusals: u64,
    /// When it last covered a new one.
    renewed: Option<Instant>,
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
        self.execution_halt = Some(Halted { block, unpersisted: None, logged: None, refused, refusals: 0, renewed: None });
        self.stop_signatures();
        self.log_execution_halt();
    }

    /// Enters the halt: in memory at once, then on the disk.
    pub(super) fn enter_execution_halt(&mut self, refused: RefusedCommit) {
        if self.execution_halt.is_some() {
            return;
        }
        let block = format!("{} at height {:?}: {}", refused.block, refused.number, refused.reason);
        let refusals = self.refused_commits();
        let refused = Box::new(refused);
        let unpersisted = self.execution_halt_dir().map(|_| (refused.clone(), Instant::now(), 0));
        self.execution_halt =
            Some(Halted { block, unpersisted, logged: None, refused: Some(refused), refusals, renewed: Some(Instant::now()) });
        self.stop_signatures();
        self.persist_execution_halt();
    }

    /// How many commits the execution layer has refused in this process, own
    /// blocks among them.
    fn refused_commits(&self) -> u64 {
        self.driver.commits_refused().saturating_add(self.committed_own_refusals().count() as u64)
    }

    /// The execution layer has refused a commit again while the node is halted:
    /// an execution of the block before that shows nothing any more, so the halt
    /// counts from now on. Written at most once a minute.
    pub(super) fn renew_execution_halt(&mut self) {
        if self.execution_halt_dir().is_none() {
            return;
        }
        let refusals = self.refused_commits();
        let Some(halted) = self.execution_halt.as_mut() else { return };
        if refusals <= halted.refusals || halted.renewed.is_some_and(|at| at.elapsed() < crate::safety_halt::HALT_LOG_EVERY) {
            return;
        }
        (halted.refusals, halted.renewed) = (refusals, Some(Instant::now()));
        let Some(refused) = halted.refused.as_mut() else { return };
        refused.halted_at_ms = crate::safety_halt::now_ms();
        halted.unpersisted = Some((refused.clone(), Instant::now(), 0));
        self.persist_execution_halt();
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
        match (self.execution_halt_persist)(&dir, &refused) {
            Ok(()) => {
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
