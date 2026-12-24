// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The execution halt that came with a handover file, in the running node
//! ([`crate::handover::halt`]): the abstention of the new directory does not end
//! while it stands. It is over once this node's execution layer has executed the
//! block itself.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use n42_h2_execution::ExecutionLayer;
use tracing::{error, info, warn};

use super::{H2Service, EXECUTED_AGO_DEADLINE};
use crate::handover::halt;

/// The least time between two questions to the execution layer, which remembers
/// its last few thousand executions.
const ASK_EVERY: Duration = Duration::from_secs(1);

/// The halt and the work on it.
#[derive(Debug, Default)]
pub(super) struct TakenHalt {
    /// The directory, and the halt where it could be read.
    standing: Option<(PathBuf, Option<halt::TakenHalt>)>,
    asked: Option<Instant>,
    said: Option<Instant>,
}

impl TakenHalt {
    /// Whether no abstention ends here.
    pub(super) const fn stands(&self) -> bool {
        self.standing.is_some()
    }
}

impl<E: ExecutionLayer> H2Service<E> {
    /// Before the first step. A member that would sign beside such a halt is not
    /// one that a handover start has left: it signs nothing.
    pub(super) fn read_taken_halt(&mut self) {
        let Some(dir) = self.safety_halt_file.as_deref().and_then(Path::parent).map(Path::to_owned) else { return };
        let halt = match halt::standing(&dir) {
            Ok(None) => return,
            Ok(halt) => halt,
            Err(why) => {
                error!(target: "n42.h2.node", %why, "the halt that came with the handover file cannot be read: this member signs nothing. Operator: report it");
                None
            }
        };
        self.taken_halt.standing = Some((dir, halt));
        if !self.engine.vote_floor().is_abstaining() {
            self.engine.halt_voting("handover_halt");
        }
    }

    /// Asks the execution layer whether it has executed the block since, and ends
    /// the halt then: on the disk first.
    pub(super) async fn look_at_taken_halt(&mut self) {
        let Some((dir, Some(halt))) = self.taken_halt.standing.clone() else { return };
        let now = Instant::now();
        if self.taken_halt.asked.is_some_and(|at| now < at + ASK_EVERY) {
            return;
        }
        self.taken_halt.asked = Some(now);
        let el = self.driver.execution_layer_arc();
        let executed = match tokio::time::timeout(EXECUTED_AGO_DEADLINE, halt.executed(&*el)).await {
            Ok(Ok(executed)) => executed,
            Ok(Err(_)) | Err(_) => false,
        };
        if executed {
            match halt::end(&dir) {
                Ok(kept) => {
                    info!(target: "n42.h2.node", block = %halt.block, height = halt.height, kept = %kept.display(),
                        "this execution layer has executed the block on which the member had halted before its handover: that halt is over");
                    self.taken_halt.standing = None;
                }
                Err(err) => error!(target: "n42.h2.node", dir = %dir.display(), %err,
                    "could not note that the halt from before the handover is over; this member goes on abstaining, and it is tried again"),
            }
            return;
        }
        if self.taken_halt.said.is_none_or(|at| now >= at + crate::safety_halt::HALT_LOG_EVERY) {
            self.taken_halt.said = Some(now);
            warn!(target: "n42.h2.node", block = %halt.block, height = halt.height,
                "the member that gave the handover file had halted on this block: nothing is signed until this execution layer has executed it");
        }
    }
}
