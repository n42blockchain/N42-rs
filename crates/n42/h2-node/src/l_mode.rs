// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The service's side of the L mode (perf knob `N42_PERF_L=1`): the AM35
//! commit-vote gate on a frame-described block.
//!
//! A block that reached this node as a frame description (compact body
//! version 2) is durable here when every frame it names is below the frame
//! log's durable mark ([`crate::frame_log`]) and its compact record (~15 KB)
//! is synced in the block journal. A named frame that is not here is
//! fetched from the peers' feeds ([`crate::frame_feed`]), appended and
//! synced first; the vote waits. A node whose frame log has failed never
//! reports such a block durable, so it never commit-votes for it.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant};

use alloy_primitives::{Bytes, B256};
use tracing::{info, warn};

use crate::frame_feed::{FetchOutcome, Gateways};
use crate::frame_log::FrameLog;

/// Own compact bodies kept for the journal.
const OWN_COMPACT_KEPT: usize = 256;
/// A failed fetch is tried again after this.
const FETCH_RETRY: Duration = Duration::from_millis(250);
/// Per-block bookkeeping bound (blocks waiting, fetch counts).
const TRACKED_BLOCKS: usize = 1024;

/// What the gate says of one frame-described block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LGate {
    /// Every named frame is durable here (and pinned against pruning).
    Ready {
        /// Frames the block names.
        frames: usize,
    },
    /// Not yet: the reason, for the log.
    Wait(&'static str),
    /// The body is not a frame description: the L gate does not apply.
    NotFrames,
}

/// The service's L state.
#[derive(Debug)]
pub struct LMode {
    pub(crate) log: FrameLog,
    peers: Arc<Vec<String>>,
    gateways: Gateways,
    fetch_timeout: Duration,
    own_compact: HashMap<B256, Bytes>,
    own_order: VecDeque<B256>,
    wait_started: HashMap<B256, Instant>,
    fetched: HashMap<B256, usize>,
    fetch_inflight: HashSet<B256>,
    fetch_retry_at: HashMap<B256, Instant>,
    fetch_tx: tokio::sync::mpsc::UnboundedSender<(B256, FetchOutcome)>,
    fetch_rx: tokio::sync::mpsc::UnboundedReceiver<(B256, FetchOutcome)>,
    failed_warned: bool,
    root_refused: HashSet<B256>,
}

/// The transactions root the frames a description names give, in order,
/// from this node's frame log: each whole frame's root is its id; only the
/// last may be a prefix, rooted over its first `count` transactions' hashes
/// (read back from the log). Mirrors the follower's assembly by
/// description (`engine_validator::by_description`).
pub fn description_root(log: &FrameLog, frames: &[(B256, u32)]) -> Result<B256, String> {
    if frames.is_empty() {
        return Ok(alloy_consensus::EMPTY_ROOT_HASH);
    }
    let ids: Vec<B256> = frames.iter().map(|(id, _)| *id).collect();
    let held = log.tx_counts(&ids);
    let last = frames.len() - 1;
    let mut leaves = Vec::with_capacity(frames.len());
    for (k, ((id, count), held)) in frames.iter().zip(held).enumerate() {
        let held = held.ok_or_else(|| format!("frame {id} is not durable here"))?;
        if *count == held {
            leaves.push(*id);
        } else if k == last && *count < held && *count > 0 {
            let bytes = log.read(id).ok_or_else(|| format!("frame {id} cannot be read back"))?;
            let txs = crate::frame_feed::frame_transactions(&bytes).map_err(|err| format!("frame {id}: {err}"))?;
            let hashes: Vec<B256> = txs[..*count as usize].iter().map(alloy_primitives::keccak256).collect();
            leaves.push(n42_tx_types::frame_root(&hashes));
        } else {
            return Err(format!("frame {id} holds {held} transactions, the description names {count} of it"));
        }
    }
    Ok(n42_tx_types::frame_tree_root(&leaves))
}

/// Rebuilds a block's full gov5 body from its frame description (the
/// journal's compact record) and this node's frame log: every named frame
/// must be in the log (the last possibly cut to its prefix), and the
/// rebuilt transactions must give the header's transactions root. Any
/// failure is an error: a partial body is never returned.
pub fn rebuild_body(
    log: &FrameLog,
    compact: &[u8],
    profile: n42_h2_consensus::header_profile::N42HeaderProfile,
    profile1: bool,
) -> Result<Bytes, String> {
    let decoded = n42_h2_consensus::decode_compact_body_with(compact, profile, profile1)
        .map_err(|err| format!("the record does not decode: {err}"))?;
    let frames = decoded.frames.clone().ok_or("the record is not a frame description")?;
    let last = frames.len().saturating_sub(1);
    let mut transactions: Vec<Bytes> = Vec::new();
    let mut layout = Vec::with_capacity(frames.len());
    for (k, (id, count)) in frames.iter().enumerate() {
        let bytes = log.read(id).ok_or_else(|| format!("frame {id} is missing from the frame log"))?;
        let txs = crate::frame_feed::frame_transactions(&bytes).map_err(|err| format!("frame {id}: {err}"))?;
        let count = *count as usize;
        if count == 0 || count > txs.len() || (k != last && count != txs.len()) {
            return Err(format!("frame {id} holds {} transactions, the description names {count} of it", txs.len()));
        }
        transactions.extend(txs[..count].iter().map(|tx| Bytes::copy_from_slice(tx)));
        layout.push(count);
    }
    let hashes: Vec<B256> = transactions.iter().map(alloy_primitives::keccak256).collect();
    let root = if transactions.is_empty() {
        alloy_consensus::EMPTY_ROOT_HASH
    } else {
        n42_tx_types::frame_tree_root_of(&hashes, &layout).ok_or("the layout does not cover the body")?
    };
    if root != decoded.header.transactions_root {
        return Err(format!("rebuilt transactions root {root} is not the header's {}", decoded.header.transactions_root));
    }
    Ok(Bytes::from(n42_h2_consensus::rebuild_gov5_body(&decoded, &transactions)))
}

impl LMode {
    /// The L state over `log`, fetching from `peers` (feed addresses, in
    /// order) and checking fetched frames against `gateways`.
    pub fn new(log: FrameLog, peers: Vec<String>, gateways: Gateways) -> Self {
        let (fetch_tx, fetch_rx) = tokio::sync::mpsc::unbounded_channel();
        Self {
            log,
            peers: Arc::new(peers),
            gateways,
            fetch_timeout: Duration::from_secs(5),
            own_compact: HashMap::new(),
            own_order: VecDeque::new(),
            wait_started: HashMap::new(),
            fetched: HashMap::new(),
            fetch_inflight: HashSet::new(),
            fetch_retry_at: HashMap::new(),
            fetch_tx,
            fetch_rx,
            failed_warned: false,
            root_refused: HashSet::new(),
        }
    }

    /// The frame log.
    pub const fn log(&self) -> &FrameLog {
        &self.log
    }

    /// Keeps this node's own block's frame description for its journal
    /// record.
    pub(crate) fn remember_own(&mut self, block: B256, compact: Bytes) {
        if self.own_compact.insert(block, compact).is_none() {
            self.own_order.push_back(block);
            while self.own_order.len() > OWN_COMPACT_KEPT {
                if let Some(old) = self.own_order.pop_front() {
                    self.own_compact.remove(&old);
                }
            }
        }
    }

    pub(crate) fn own_compact(&self, block: &B256) -> Option<Bytes> {
        self.own_compact.get(block).cloned()
    }

    /// Notes when the engine first asked for `block`'s durability.
    pub(crate) fn note_wanted(&mut self, block: B256) {
        if self.wait_started.len() >= TRACKED_BLOCKS {
            self.wait_started.clear();
        }
        self.wait_started.entry(block).or_insert_with(Instant::now);
    }

    /// The wait for `block`'s durability, and the frames fetched for it;
    /// forgets both.
    pub(crate) fn finish(&mut self, block: B256) -> (Duration, usize) {
        let waited = self.wait_started.remove(&block).map_or(Duration::ZERO, |at| at.elapsed());
        (waited, self.fetched.remove(&block).unwrap_or(0))
    }

    /// Applies the fetches that ended: a block with frames still missing
    /// is fetched again after [`FETCH_RETRY`].
    /// Whether `block` is cached as refused for its root (tests).
    #[cfg(test)]
    pub(crate) fn root_refused(&self, block: &B256) -> bool {
        self.root_refused.contains(block)
    }

    pub(crate) fn drain_fetches(&mut self) {
        while let Ok((block, outcome)) = self.fetch_rx.try_recv() {
            self.fetch_inflight.remove(&block);
            if outcome.still_missing.is_empty() {
                self.fetch_retry_at.remove(&block);
            } else {
                warn!(
                    target: "n42.l",
                    ?block,
                    admitted = outcome.admitted,
                    still_missing = outcome.still_missing.len(),
                    "frames a block names could not all be fetched; its commit vote stays held, fetched again shortly"
                );
                self.fetch_retry_at.insert(block, Instant::now() + FETCH_RETRY);
            }
        }
    }

    /// The gate on `block` (number `number`), described by `compact`.
    pub(crate) fn gate(
        &mut self,
        block: B256,
        number: u64,
        compact: &[u8],
        profile: n42_h2_consensus::header_profile::N42HeaderProfile,
        profile1: bool,
    ) -> LGate {
        if !n42_h2_consensus::is_compact_frame_body(compact) {
            return LGate::NotFrames;
        }
        // A block whose frames were found not to give its root stays
        // refused: its inputs (the description of record and frames named
        // by content) cannot change, so nothing is read or hashed again on
        // the next sync wakeup.
        if self.root_refused.contains(&block) {
            return LGate::Wait("the named frames do not give the header's transactions root");
        }
        let Ok(decoded) = n42_h2_consensus::decode_compact_body_with(compact, profile, profile1) else {
            return LGate::Wait("the frame description does not decode");
        };
        let Some(frames) = decoded.frames else { return LGate::NotFrames };
        let ids: Vec<B256> = frames.iter().map(|(id, _)| *id).collect();
        let check = self.log.check_and_pin(&ids, number);
        if check.failed {
            if !self.failed_warned {
                self.failed_warned = true;
                tracing::error!(target: "n42.l", ?block, "the frame log has failed: no block naming frames can be made durable here, so this node casts no commit vote for one");
            }
            return LGate::Wait("the frame log has failed; never durable here");
        }
        if !check.missing.is_empty() {
            if self.peers.is_empty() {
                return LGate::Wait("named frames are missing and no N42_L_FETCH peer is configured");
            }
            let due = self.fetch_retry_at.get(&block).is_none_or(|at| Instant::now() >= *at);
            if !self.fetch_inflight.contains(&block) && due {
                self.spawn_fetch(block, check.missing);
            }
            return LGate::Wait("named frames are missing; fetching them");
        }
        if !check.pending.is_empty() {
            return LGate::Wait("named frames are admitted and not yet synced");
        }
        // The frames, in order, must give the header's transactions root:
        // what is durable here is then the block the vote is for.
        let root = description_root(&self.log, &frames);
        if root.as_ref().ok() != Some(&decoded.header.transactions_root) {
            if self.root_refused.len() >= TRACKED_BLOCKS {
                self.root_refused.clear();
            }
            // Cached for the block's lifetime here (see the top of `gate`);
            // a frame that could not be read back is not a verdict.
            let transient = matches!(&root, Err(err) if err.contains("cannot be read back"));
            if transient {
                return LGate::Wait("a named frame could not be read back from the frame log");
            }
            if self.root_refused.insert(block) {
                metrics::counter!("n42_l_root_mismatch_total").increment(1);
                tracing::error!(
                    target: "n42.l",
                    ?block,
                    number,
                    header_root = %decoded.header.transactions_root,
                    frames = ids.len(),
                    found = ?root,
                    "the frames a block's description names do not give its transactions root: no commit vote"
                );
            }
            return LGate::Wait("the named frames do not give the header's transactions root");
        }
        // Only a block whose frames passed the root check moves inclusion
        // (the marker pruning of unnamed segments waits on).
        self.log.note_included(&ids);
        LGate::Ready { frames: ids.len() }
    }

    fn spawn_fetch(&mut self, block: B256, missing: Vec<B256>) {
        if self.fetched.len() >= TRACKED_BLOCKS {
            self.fetched.clear();
        }
        *self.fetched.entry(block).or_default() += missing.len();
        self.fetch_inflight.insert(block);
        metrics::counter!("n42_l_slow_path_frames_total").increment(missing.len() as u64);
        info!(target: "n42.l", ?block, missing = missing.len(), "named frames not here: fetching from peers before the commit vote");
        let (log, peers, gateways, timeout, tx) =
            (self.log.clone(), Arc::clone(&self.peers), self.gateways.clone(), self.fetch_timeout, self.fetch_tx.clone());
        tokio::task::spawn_blocking(move || {
            let outcome = crate::frame_feed::fetch_and_admit(&log, &peers, &missing, &gateways, timeout);
            let _ = tx.send((block, outcome));
            // Wake the loop: a fetch that admitted nothing produces no sync.
            log.notifier().notify_one();
        });
    }
}
