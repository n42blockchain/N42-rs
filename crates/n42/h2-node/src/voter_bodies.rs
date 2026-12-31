// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! `N42_PERF_VOTER_BODIES=1`: every member holds each block's whole body, for
//! measurements in which several members share one execution layer.
//!
//! A member's commit vote waits ([`crate::service`], AM35's wait) until this
//! module has checked the block's transactions against the header's root and
//! synced them to the member's own journal. It uses only the two parts that
//! reached this member over the network, or that it built as the leader: the
//! frame description (the layout) and the whole body. It has no handle on the
//! execution layer, so a body that is only there counts for nothing.
//!
//! The journal is not pruned: it is the measurement's evidence.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, PoisonError};

use alloy_primitives::{keccak256, Bytes, B256};
use n42_h2_net::HeaderProfile;
use n42_tx_types::FrameLayout;

use crate::block_journal::BlockJournal;

/// Blocks whose parts are remembered; far more than the blocks in flight.
const REMEMBERED: usize = 64;

/// Whether the switch is on, by the variables `lookup` reads; an error where
/// it must not be (profile 1, chain 94) or cannot work.
pub fn requested(lookup: impl Fn(&str) -> Option<String>, profile1: bool, chain_id: u64) -> Result<bool, String> {
    let on = |name: &str| lookup(name).as_deref() == Some("1");
    if !on("N42_PERF_VOTER_BODIES") {
        return Ok(false);
    }
    if profile1 || chain_id == 94 {
        return Err(format!("N42_PERF_VOTER_BODIES is a benchmark setting; it is refused on profile 1 and on chain 94 (this is chain {chain_id})"));
    }
    if !on("N42_BODY_ONCE") || !on("N42_COMPACT_BODY") || on("N42_TAKE_COMPACT") {
        return Err("N42_PERF_VOTER_BODIES needs N42_BODY_ONCE=1, N42_COMPACT_BODY=1 and no N42_TAKE_COMPACT: the leader sends the frame description and the whole body".to_owned());
    }
    Ok(true)
}

/// The parts of one block this member received.
#[derive(Debug, Default)]
struct Parts {
    body: Option<Bytes>,
    layout: Option<Bytes>,
}

/// The bodies this member received, and the journal it syncs them to.
#[derive(Debug)]
pub struct VoterBodies {
    journal: Arc<Mutex<BlockJournal>>,
    parts: HashMap<B256, Parts>,
    order: VecDeque<B256>,
}

impl VoterBodies {
    /// Over an open journal.
    pub fn new(journal: BlockJournal) -> Self {
        Self { journal: Arc::new(Mutex::new(journal)), parts: HashMap::new(), order: VecDeque::new() }
    }

    /// Takes the whole body of `hash`; the first copy counts.
    pub fn body(&mut self, hash: B256, bytes: &Bytes) -> Option<Job> {
        self.part(hash, |parts| &mut parts.body, bytes)
    }

    /// Takes the frame description of `hash`; the first copy counts.
    pub fn layout(&mut self, hash: B256, bytes: &Bytes) -> Option<Job> {
        self.part(hash, |parts| &mut parts.layout, bytes)
    }

    /// Files one part; the work to do when it was the missing one.
    fn part(&mut self, hash: B256, which: impl Fn(&mut Parts) -> &mut Option<Bytes>, bytes: &Bytes) -> Option<Job> {
        if !self.parts.contains_key(&hash) {
            self.order.push_back(hash);
            if self.order.len() > REMEMBERED && let Some(oldest) = self.order.pop_front() {
                self.parts.remove(&oldest);
            }
        }
        let parts = self.parts.entry(hash).or_default();
        let slot = which(parts);
        if slot.is_some() {
            return None;
        }
        *slot = Some(bytes.clone());
        let job = Job { hash, body: parts.body.clone()?, layout: parts.layout.clone()?, journal: Arc::clone(&self.journal) };
        // The job holds the bytes now; a later copy finds the slots taken.
        *parts = Parts { body: Some(Bytes::new()), layout: Some(Bytes::new()) };
        Some(job)
    }
}

/// One block's check and synced write, run off the service's loop.
#[derive(Debug)]
pub struct Job {
    /// The block.
    pub hash: B256,
    body: Bytes,
    layout: Bytes,
    journal: Arc<Mutex<BlockJournal>>,
}

impl Job {
    /// Checks the body against the header's transactions root, then writes
    /// body and frame description as one journal record and syncs it. The
    /// block's number and how many transactions it holds.
    pub fn run(self, profile: HeaderProfile) -> Result<(u64, usize), String> {
        use rayon::prelude::*;
        let block = n42_h2_consensus::decode_raw_block_body_ref(&self.body, profile).map_err(|err| err.to_string())?;
        let described = n42_h2_consensus::decode_compact_body(&self.layout, profile).map_err(|err| err.to_string())?;
        if block.block_hash != self.hash || described.block_hash != self.hash {
            return Err("a part names another block".to_owned());
        }
        let hashes: Vec<B256> = block.transactions.par_iter().map(|tx| keccak256(tx)).collect();
        // A body that is not made of frames is cut by the chain's rule.
        let layout = match &described.frames {
            Some(frames) => FrameLayout::from_sizes(frames.iter().map(|(_, count)| *count as usize)),
            None => FrameLayout::cut(hashes.len()),
        };
        let root = layout.and_then(|layout| layout.root_over(&hashes)).map_err(|err| format!("{err:?}"))?;
        if root != block.header.transactions_root {
            return Err(format!("the transactions give root {root}, the header names {}", block.header.transactions_root));
        }
        let record = [&self.body[..], &self.layout[..]].concat();
        self.journal
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .append(block.header.number, self.hash, block.header.parent_hash, &record)
            .map_err(|err| err.to_string())?;
        Ok((block.header.number, hashes.len()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_switch_is_off_by_default_and_refused_on_profile_1_and_chain_94() {
        let env = |set: &'static [(&'static str, &'static str)]| {
            move |name: &str| set.iter().find(|(key, _)| *key == name).map(|(_, value)| (*value).to_owned())
        };
        const ON: &[(&str, &str)] = &[("N42_PERF_VOTER_BODIES", "1"), ("N42_BODY_ONCE", "1"), ("N42_COMPACT_BODY", "1")];
        assert_eq!(requested(env(&[]), true, 94), Ok(false), "off by default, on every chain");
        assert_eq!(requested(env(ON), false, 1220), Ok(true));
        for (profile1, chain_id) in [(true, 1220), (false, 94), (true, 94)] {
            assert!(requested(env(ON), profile1, chain_id).expect_err("refused").contains("refused on profile 1 and on chain 94"));
        }
        // Without the whole body on the wire no voter could ever vote.
        const ELIDED: &[(&str, &str)] =
            &[("N42_PERF_VOTER_BODIES", "1"), ("N42_BODY_ONCE", "1"), ("N42_COMPACT_BODY", "1"), ("N42_TAKE_COMPACT", "1")];
        requested(env(ELIDED), false, 1220).expect_err("the leader never holds the transactions");
        requested(env(&[("N42_PERF_VOTER_BODIES", "1")]), false, 1220).expect_err("the body's road is off");
    }
}
