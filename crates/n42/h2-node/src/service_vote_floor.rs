// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The end of an abstention under a collected vote floor, for the running
//! node and on the disk in one (`n42_h2_consensus::protocol::vote_floor`).
//!
//! 1. The last commit is above the floor, its block is durable here and proven
//!    so with every ancestor.
//! 2. Every message that had arrived by then is handled, wherever it waits:
//!    in the transport, for its connection's budget or its second, in a check,
//!    behind a check of the same bytes, or as the certificate in the header of
//!    a block that waits. What comes later delays nothing ([`Checks::mark`]).
//! 3. The checkpoint is written, then the floor, raised over every view those
//!    messages showed; only then is it in force.
//!
//! A step that fails, or takes too long, leaves the member abstaining, and is
//! tried again with a new mark.
//!
//! [`Checks::mark`]: super::checks::Checks::mark

use std::time::{Duration, Instant};

use alloy_primitives::B256;
use n42_h2_execution::ExecutionLayer;
use tracing::{debug, warn};

use super::{H2Service, ServiceError, ServiceEvent};

/// The least time between two tries.
const FLOOR_RETRY: Duration = Duration::from_millis(500);
/// How long what had arrived may take to be handled.
const MARK_AT_MOST: Duration = Duration::from_secs(30);
/// As many events as the transport can hold: it hands them out in order, so
/// after this many every one that had arrived is taken.
const TRANSPORT_HOLDS: usize = 16_384;
/// How many certificates of waiting blocks one try verifies.
const WAITING_CERTIFICATES: usize = 64;

impl<E: ExecutionLayer> H2Service<E> {
    /// Ends the abstention if it can end now. Only for a commit whose own
    /// checkpoint went through: one that was held back is not written by this
    /// road. A block that came by a pull is journalled for no commit vote, so
    /// that is asked for here. Nothing on a member without a collected floor.
    /// Returns whether anything moved: events were taken, or the abstention ended.
    pub(super) async fn secure_collected_floor(&mut self, events: &mut Vec<ServiceEvent>) -> Result<bool, ServiceError> {
        if self.engine.collected_floor().is_none_or(|floor| self.engine.last_committed_qc().view <= floor) {
            self.floor_mark = None;
            return Ok(false);
        }
        let Some((view, block)) = self.commit_to_secure() else { return Ok(false) };
        let now = Instant::now();
        let marked = match self.floor_mark {
            Some(at) if self.checks.before_mark() > 0 => {
                if now.saturating_duration_since(at) >= MARK_AT_MOST {
                    self.floor_mark = None;
                    warn!(target: "n42.h2.node", view, "messages that had arrived are still being checked; this member goes on abstaining");
                }
                return Ok(false);
            }
            mark => mark.is_some(),
        };
        if !marked && self.floor_tried.is_some_and(|at| now < at + FLOOR_RETRY) {
            return Ok(false);
        }
        self.floor_mark = None;
        self.floor_tried = Some(now);
        if !self.is_secured(view, block).await {
            return Ok(false);
        }
        let mut moved = false;
        if !marked {
            let (all, took) = self.take_what_arrived(events).await?;
            moved = took;
            if !all {
                debug!(target: "n42.h2.node", view, "what had arrived is not all taken; this member goes on abstaining");
                // From the end of the try: it lasted longer than the pause, and
                // the drain it runs in would begin the next one at once.
                self.floor_tried = Some(Instant::now());
                return Ok(moved);
            }
            self.checks.mark();
            self.start_checks();
            if self.checks.before_mark() > 0 {
                self.floor_mark = Some(Instant::now());
                return Ok(moved);
            }
        }
        if !self.waiting_blocks_are_covered() {
            warn!(target: "n42.h2.node", view, "too many certificates of waiting blocks do not verify; this member goes on abstaining");
            return Ok(moved);
        }
        // A chain that goes on commits while messages are taken: the later commit
        // takes the place of the one before, once it is proven as that
        // one was. While it is on its way here the mark stays, and what had
        // arrived is not taken again. No mark stays once the floor is given up.
        let Some(last) = self.commit_to_secure() else {
            if self.engine.collected_floor().is_some() {
                self.floor_mark = Some(Instant::now());
            }
            return Ok(moved);
        };
        if last != (view, block) && !self.is_secured(last.0, last.1).await {
            return Ok(moved);
        }
        if self.commit_to_secure() != Some(last) || self.engine.collected_floor_secured().is_none() {
            return Ok(moved);
        }
        if let Err(error) = self.write_checkpoint() {
            warn!(target: "n42.h2.node", %error, view, "could not write the checkpoint that secures the collected vote floor; tried again");
        } else if let Err(error) = self.engine.settle_collected_floor() {
            warn!(target: "n42.h2.node", %error, view, "could not end the abstention on the disk; tried again");
        } else {
            moved = true;
        }
        Ok(moved)
    }

    /// Whether `block`, the last commit's of `view`, is durable
    /// here with its ancestors, for the engine and as the journal and the
    /// execution layer are now. Takes no message.
    async fn is_secured(&mut self, view: u64, block: B256) -> bool {
        if self.engine.collected_floor_secured().is_none() {
            self.make_durable(block).await;
        }
        if self.engine.collected_floor_secured().is_none() {
            return false;
        }
        // The engine remembers that the block was durable.
        if let Err(reason) = self.proven_durable(block).await {
            debug!(target: "n42.h2.node", view, %block, reason, "the commit above the collected vote floor does not end the abstention yet");
            return false;
        }
        true
    }

    /// A message that had arrived was lost unchecked, by no fault of the
    /// connection that brought it: what it showed no later look finds. This
    /// member abstains on and collects a new floor, which needs a commit above
    /// it again.
    pub(super) fn collect_floor_anew(&mut self) {
        if self.engine.drop_collected_floor() || self.view_reports.is_collecting() {
            warn!(target: "n42.h2.node", "a message was lost unchecked: the vote floor is collected anew");
            self.view_reports.collect(&self.engine);
            self.floor_mark = None;
        }
    }

    /// Handles what the transport holds, until nothing came for a moment, so
    /// that what is still in a connection's task comes too. A peer may never
    /// stop sending: all that had arrived is taken too once the transport was
    /// found empty, or once as many events are taken as it can hold. `false`
    /// when none of that happened in time. Beside it, whether any was handled.
    async fn take_what_arrived(&mut self, events: &mut Vec<ServiceEvent>) -> Result<(bool, bool), ServiceError> {
        const QUIET: Duration = Duration::from_millis(100);
        const AT_MOST: Duration = Duration::from_secs(5);
        let end = Instant::now() + AT_MOST;
        let (mut was_empty, mut took) = (false, false);
        for _ in 0..TRANSPORT_HOLDS {
            if Instant::now() >= end {
                return Ok((was_empty, took));
            }
            // Unconstrained: a spent task budget is not an empty transport.
            let held = tokio::task::unconstrained(async {
                tokio::select! {
                    biased;
                    event = self.transport.next_event() => Some(event),
                    () = std::future::ready(()) => None,
                }
            });
            let event = match held.await {
                Some(event) => event,
                None => {
                    was_empty = true;
                    match tokio::time::timeout(QUIET, self.transport.next_event()).await {
                        Ok(event) => event,
                        Err(_) => return Ok((true, took)),
                    }
                }
            };
            took = true;
            self.handle_transport_event(event.ok_or(ServiceError::TransportEnded)?)?;
            while let Some(output) = self.next_output() {
                self.handle_output(output, events).await?;
            }
        }
        Ok((true, took))
    }

    /// Lets the floor cover the certificates in the headers of blocks that
    /// wait: the highest that verifies covers the lower ones. `false` when
    /// too many above it do not.
    fn waiting_blocks_are_covered(&mut self) -> bool {
        let covered = self.engine.least_vote_floor();
        let mut above = Vec::new();
        {
            let pulled = self.catch_up.iter().flat_map(|pull| pull.anchored.waiting().map(|(block, _)| &block.header));
            let unnamed = self.unnamed.waiting().map(|block| &block.header);
            for header in self.block_headers.values().chain(unnamed).chain(pulled) {
                if let Ok(Some((key, qc))) = self.header_qc_wire(header)
                    && qc.view >= covered
                {
                    above.push((qc.view, key, header.clone()));
                }
            }
        }
        above.sort_unstable_by_key(|(view, key, _)| std::cmp::Reverse((*view, *key)));
        above.dedup_by_key(|(_, key, _)| *key);
        for (view, _, header) in above.iter().take(WAITING_CERTIFICATES) {
            if matches!(self.check_header_qc(header), Ok(Some(_))) {
                self.engine.note_shown_view(view.saturating_add(1));
                return true;
            }
        }
        above.len() <= WAITING_CERTIFICATES
    }

    /// The last commit, when [`Self::secure_collected_floor`] has work with
    /// it. Not while blocks of a pull wait that nobody has looked at.
    fn commit_to_secure(&self) -> Option<(u64, B256)> {
        let floor = self.engine.collected_floor()?;
        let commit = (self.engine.last_committed_qc().view, self.engine.last_committed_qc().block_hash);
        (commit.0 > floor
            && self.checkpointed == Some(commit)
            && self.imported.contains(&commit.1)
            && !self.blocks_of_a_pull_wait()
            && self.safety_halt.is_none())
        .then_some(commit)
    }

    pub(super) fn blocks_of_a_pull_wait(&self) -> bool {
        !self.pending_imports.is_empty()
            || self.pulled_roots.under_way()
            || self.catch_up.as_ref().and_then(|pull| pull.sched.as_ref()).is_some_and(|sched| sched.buffered() > 0)
    }

    /// When [`Self::secure_collected_floor`] is due though nothing arrives. A
    /// check that ends wakes the loop by itself.
    pub(super) fn floor_wake(&self) -> Option<Instant> {
        self.commit_to_secure()?;
        Some(match self.floor_mark {
            Some(at) => at + MARK_AT_MOST,
            None => self.floor_tried.map_or_else(Instant::now, |at| at + FLOOR_RETRY),
        })
    }
}
