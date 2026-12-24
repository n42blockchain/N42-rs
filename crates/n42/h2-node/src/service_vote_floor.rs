// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The end of an abstention under a collected or a given vote floor, for the running
//! node and on the disk in one (`n42_h2_consensus::protocol::vote_floor`). Under a
//! handed floor the lock in force takes the place of the commit in all of this.
//!
//! 1. A commit is above the floor, its block is durable here and proven so with
//!    every ancestor. Later commits, whose blocks may be on their way, change
//!    nothing about it.
//! 2. Every message that had arrived by then is handled, wherever it waits:
//!    in the transport, for its verdict on a block's body, for its connection's
//!    budget or its second, in a check,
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
/// How many commits above the floor are kept while their blocks are on their way.
const COMMITS_KEPT: usize = 64;

impl<E: ExecutionLayer> H2Service<E> {
    /// Ends the abstention if it can end now. Only for a commit whose own
    /// checkpoint went through: one that was held back is not written by this
    /// road. A block that came by a pull is journalled for no commit vote, so
    /// that is asked for here. Nothing on a member without a collected floor.
    /// Returns whether anything moved: events were taken, or the abstention ended.
    pub(super) async fn secure_collected_floor(&mut self, events: &mut Vec<ServiceEvent>) -> Result<bool, ServiceError> {
        self.engine.record_floor_bar();
        self.look_at_execution_halt().await;
        self.look_at_taken_halt().await;
        let by_lock = self.engine.waits_for_handed_lock();
        if !by_lock && self.engine.collected_floor().is_none_or(|floor| self.engine.last_committed_qc().view <= floor) {
            self.floor_mark = None;
            return Ok(false);
        }
        let Some(lowest) = self.commit_to_secure() else { return Ok(false) };
        let now = Instant::now();
        let marked = match self.floor_mark {
            Some(at) if self.checks.before_mark() > 0 => {
                if now.saturating_duration_since(at) >= MARK_AT_MOST {
                    self.floor_mark = None;
                    warn!(target: "n42.h2.node", view = lowest.0, "messages that had arrived are still being checked; this member goes on abstaining");
                }
                return Ok(false);
            }
            mark => mark.is_some(),
        };
        if !marked && self.floor_tried.is_some_and(|at| now < at + FLOOR_RETRY) {
            return Ok(false);
        }
        // The mark lies behind the commit that the try began with. Later ones
        // take nothing from it, so a chain that goes on does not hold it up. A
        // floor that has risen over that commit needs another, and a new mark.
        // A lock is asked for as it is now: a later one keeps the mark, and none
        // of its marks counts for a commit.
        let mut marked = marked && (by_lock || self.floor_try.is_some());
        let (mut view, mut block) = self.floor_try.filter(|_| marked && !by_lock).unwrap_or(lowest);
        self.floor_mark = None;
        self.floor_tried = Some(now);
        if !self.is_secured(view, block).await {
            // The next one may be proven without it. No mark lies behind that one.
            let Some(next) = self.commit_to_secure_above(view).filter(|_| !by_lock) else { return Ok(false) };
            if !self.is_secured(next.0, next.1).await {
                return Ok(false);
            }
            ((view, block), marked) = (next, false);
        }
        self.floor_try = (!by_lock).then_some((view, block));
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
        // A message of this key from elsewhere: from now on a commit is needed.
        if self.engine.waits_for_handed_lock() != by_lock {
            return Ok(moved);
        }
        Ok(self.end_by(view, block).await || moved)
    }

    /// Ends the abstention by the commit of `block` in `view`, once all that had
    /// arrived is handled, or by the lock in force, which may be a later one than
    /// that by now. Returns whether it ended.
    pub(super) async fn end_by(&mut self, view: u64, block: B256) -> bool {
        if !self.waiting_blocks_are_covered() {
            warn!(target: "n42.h2.node", view, "too many certificates of waiting blocks do not verify; this member goes on abstaining");
            return false;
        }
        let (view, block) = if self.engine.waits_for_handed_lock() {
            let Some(lock) = self.commit_to_secure() else {
                self.floor_mark = Some(Instant::now());
                return false;
            };
            lock
        } else {
            (view, block)
        };
        // What was taken may have raised the floor over this commit or given it
        // up, and a commit among it prunes the journal.
        if !self.is_secured(view, block).await {
            return false;
        }
        // Or it brought a pulled block, a halt, or a commit whose checkpoint did
        // not go through. That passes, and what had arrived is handled: the mark
        // stays, so that it is not all taken again.
        if self.commit_to_secure().is_none() {
            self.floor_mark = Some(Instant::now());
            return false;
        }
        // The checkpoint names the last commit, whose own went through already.
        if let Err(error) = self.write_checkpoint() {
            warn!(target: "n42.h2.node", %error, view, "could not write the checkpoint that secures the collected vote floor; tried again");
        } else if let Err(error) = self.engine.settle_collected_floor_by(view, &block) {
            warn!(target: "n42.h2.node", %error, view, "could not end the abstention on the disk; tried again");
        } else {
            self.floor_try = None;
            self.floor_commits.clear();
            return true;
        }
        false
    }

    /// Whether `block`, committed in `view`, is above the floor and durable here
    /// with its ancestors, for the engine and as the journal and the execution
    /// layer are now. A record that the journal lacks is written once more. Of
    /// the lock beside a handed floor also that its chain contains the commits it
    /// is compared with. Takes no message.
    async fn is_secured(&mut self, view: u64, block: B256) -> bool {
        if self.engine.collected_floor_secured_by(view, &block).is_none() {
            self.make_durable(block).await;
        }
        if self.engine.collected_floor_secured_by(view, &block).is_none() {
            return false;
        }
        // The engine remembers that the block was durable.
        let mut proof = self.proven_durable(block).await;
        if proof.is_err()
            && let Some(lacking) = self.first_not_journalled(block)
        {
            self.make_durable_under(lacking, view).await;
            proof = self.proven_durable(block).await;
        }
        if let Err(reason) = proof {
            debug!(target: "n42.h2.node", view, %block, reason, "the certificate that the vote floor waits for does not end the abstention yet");
            return false;
        }
        if self.engine.waits_for_handed_lock() && !self.lock_contains_the_commit(block).await {
            self.say_lock_not_compared(view, block);
            return false;
        }
        true
    }

    /// `block` or its nearest ancestor without a record in the journal: what is
    /// asked for by a block that has one ends there and writes nothing below.
    fn first_not_journalled(&self, block: B256) -> Option<B256> {
        let journal = self.block_journal.as_ref()?;
        let mut current = block;
        while let Some((_, parent)) = journal.get(&current) {
            current = parent;
        }
        (current != self.identity.genesis_hash).then_some(current)
    }

    /// A message that had arrived was lost unchecked, by no fault of the
    /// connection that brought it: what it showed no later look finds. This
    /// member abstains on and collects a new floor, which needs a commit above
    /// it again.
    pub(super) fn collect_floor_anew(&mut self) {
        if self.engine.drop_collected_floor() || self.view_reports.is_collecting() {
            if self.view_reports.is_allowed() {
                warn!(target: "n42.h2.node", "a message was lost unchecked: the vote floor is collected anew");
            } else {
                warn!(target: "n42.h2.node", "a message was lost unchecked: the vote floor is given up, and this start collects none");
            }
            self.view_reports.collect(&self.engine);
            self.floor_mark = None;
        }
    }

    /// Handles what the transport holds, until nothing came for a moment, so
    /// that what is still in a connection's task comes too. A peer may never
    /// stop sending: all that had arrived is taken too once the transport was
    /// found empty, or once as many events are taken as it can hold, if no body
    /// that had arrived is still being judged there: its header may hold a
    /// certificate. `false` when that did not happen in time. Beside it, whether
    /// any was handled.
    async fn take_what_arrived(&mut self, events: &mut Vec<ServiceEvent>) -> Result<(bool, bool), ServiceError> {
        const QUIET: Duration = Duration::from_millis(100);
        const AT_MOST: Duration = Duration::from_secs(5);
        let end = Instant::now() + AT_MOST;
        let bodies = self.transport.body_mark();
        // Since when none of them waits. Where one did, the event of the last verdict
        // may be on its way for a moment more.
        let waited = self.transport.bodies_wait_before(bodies);
        let mut judged = (!waited).then(Instant::now);
        let came = |judged: Option<Instant>| judged.is_some_and(|at| !waited || at.elapsed() >= QUIET);
        let (mut was_empty, mut took) = (false, false);
        for _ in 0..TRANSPORT_HOLDS {
            if judged.is_none() && !self.transport.bodies_wait_before(bodies) {
                judged = Some(Instant::now());
            }
            if Instant::now() >= end {
                return Ok((was_empty && came(judged), took));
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
                        Err(_) if judged.is_some() => return Ok((true, took)),
                        Err(_) => continue,
                    }
                }
            };
            took = true;
            self.handle_transport_event(event.ok_or(ServiceError::TransportEnded)?)?;
            while let Some(output) = self.next_output() {
                self.handle_output(output, events).await?;
            }
        }
        Ok((came(judged), took))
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
            if let Ok(Some(qc)) = self.check_header_qc(header) {
                self.engine.note_own_quorum(&qc);
                self.engine.note_shown_view(view.saturating_add(1));
                return true;
            }
        }
        above.len() <= WAITING_CERTIFICATES
    }

    /// The lowest commit above the floor whose block is imported, when
    /// [`Self::secure_collected_floor`] has work with it: a later one stands on
    /// its block. The last commit counts beside the kept ones
    /// ([`n42_h2_consensus::ConsensusEngine::on_placed_chain`]). Not before the last commit's own checkpoint went through,
    /// not while blocks of a pull wait that nobody has looked at, and never on a
    /// halted member. Beside a handed floor it is the lock in force.
    pub(super) fn commit_to_secure(&self) -> Option<(u64, B256)> {
        self.commit_to_secure_above(0)
    }

    /// The same among the commits above `view`.
    fn commit_to_secure_above(&self, view: u64) -> Option<(u64, B256)> {
        let floor = self.engine.collected_floor()?.max(view);
        if self.blocks_of_a_pull_wait() || self.is_halted() || self.taken_halt.stands() {
            return None;
        }
        if self.engine.waits_for_handed_lock() {
            let lock = self.engine.locked_qc();
            return Some((lock.view, lock.block_hash)).filter(|(at, block)| *at >= view && self.imported.contains(block));
        }
        let last = (self.engine.last_committed_qc().view, self.engine.last_committed_qc().block_hash);
        if self.checkpointed != Some(last) {
            return None;
        }
        // A commit whose place on the committed chain is not shown is not carried
        // out: it ends nothing until the headers show it there.
        self.floor_commits
            .iter()
            .copied()
            .chain([last])
            .find(|(view, block)| *view > floor && self.imported.contains(block) && self.engine.on_placed_chain(*block))
    }

    pub(super) fn blocks_of_a_pull_wait(&self) -> bool {
        !self.pending_imports.is_empty()
            || self.pulled_roots.under_way()
            || self.catch_up.as_ref().and_then(|pull| pull.sched.as_ref()).is_some_and(|sched| sched.buffered() > 0)
    }

    /// Keeps the commit of the checkpoint just written for
    /// [`Self::commit_to_secure`]. With every place taken the lowest ones
    /// stay: their blocks are here first. One that the floor has risen over
    /// makes room, and without a collected floor none is kept: the next floor
    /// is above every commit until then.
    pub(super) fn note_commit_for_floor(&mut self) {
        let Some(floor) = self.engine.collected_floor() else {
            self.floor_commits.clear();
            return;
        };
        self.floor_commits.retain(|(view, _)| *view > floor);
        let above = self.floor_commits.back().map_or(floor, |(view, _)| *view);
        if let Some(commit) = self.checkpointed.filter(|(view, _)| *view > above)
            && self.floor_commits.len() < COMMITS_KEPT
        {
            self.floor_commits.push_back(commit);
        }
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
