// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The frame layout of a block, committed by its transactions root (research;
//! only on a chain whose genesis sets `frameLayoutCommitted` beside
//! `frameBlocks`).
//!
//! A bare frame tree ([`crate::frame_tree_root`]) does not say where one
//! frame ends and the next begins, so an old body cannot be bound to its
//! header without searching for the cut. Here the cut is part of the root:
//!
//! - layout = RLP list of runs in block order, run = `[count, size]`: `count`
//!   frames in a row of `size` transactions each;
//! - root = `keccak256("N42FRAMES1" || top || keccak256(RLP(layout)))`, `top`
//!   being the bare frame tree's root; an empty block keeps Ethereum's empty
//!   root.
//!
//! There is exactly one way to write a layout ([`FrameLayout::decode`]
//! refuses every other). The layout under the root fixes the number of leaves
//! at every level, so the odd-node pairing is not ambiguous here and equal
//! transaction hashes need no check.

use alloy_primitives::{keccak256, B256};
use alloy_rlp::{Decodable, Encodable, Header};

/// The prefix of the committed root's preimage.
pub const FRAME_LAYOUT_DOMAIN: &[u8; 10] = b"N42FRAMES1";
/// The most transactions a frame holds (the ingest's own limit).
pub const LAYOUT_MAX_FRAME_TXS: u64 = 10_000;
/// The most frames a block holds.
pub const LAYOUT_MAX_FRAMES: u64 = 65_536;
/// The most runs a layout holds.
pub const LAYOUT_MAX_RUNS: usize = 4_096;

/// Why a layout, or a body under it, is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum FrameLayoutError {
    /// Not the canonical RLP of a list of `[count, size]`, or bytes behind it.
    #[error("frame layout: not canonical RLP")]
    Rlp,
    /// A run of no frames, or of empty frames.
    #[error("frame layout: a zero count or size")]
    Zero,
    /// A frame larger than [`LAYOUT_MAX_FRAME_TXS`].
    #[error("frame layout: a frame of more than {LAYOUT_MAX_FRAME_TXS} transactions")]
    FrameTooLarge,
    /// Two neighbouring runs of one size.
    #[error("frame layout: neighbouring runs of the same size")]
    RunsNotMerged,
    /// More than [`LAYOUT_MAX_RUNS`] runs.
    #[error("frame layout: more than {LAYOUT_MAX_RUNS} runs")]
    TooManyRuns,
    /// More than [`LAYOUT_MAX_FRAMES`] frames.
    #[error("frame layout: more than {LAYOUT_MAX_FRAMES} frames")]
    TooManyFrames,
    /// The frames do not hold exactly the body's transactions.
    #[error("frame layout: does not cover the body exactly")]
    Coverage,
    /// The committed root is not the header's.
    #[error("frame layout: the committed root is not the header's")]
    Root,
    /// A proof's index or path does not fit the layout.
    #[error("frame layout: a proof that does not fit the layout")]
    Proof,
}

impl FrameLayoutError {
    /// The refusal's name in the test vectors.
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Rlp => "rlp",
            Self::Zero => "zero",
            Self::FrameTooLarge => "frame_too_large",
            Self::RunsNotMerged => "runs_not_merged",
            Self::TooManyRuns => "too_many_runs",
            Self::TooManyFrames => "too_many_frames",
            Self::Coverage => "coverage",
            Self::Root => "root",
            Self::Proof => "proof",
        }
    }
}

/// `count` frames in a row of `size` transactions each.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameRun {
    /// How many frames.
    pub count: u64,
    /// Transactions in each.
    pub size: u64,
}

/// A block's frame layout, within every limit of the format.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FrameLayout {
    runs: Vec<FrameRun>,
}

/// A list header at the front of `buf`, split off with its payload.
fn take_list<'a>(buf: &mut &'a [u8]) -> Result<&'a [u8], FrameLayoutError> {
    let header = Header::decode(buf).map_err(|_| FrameLayoutError::Rlp)?;
    if !header.list || header.payload_length > buf.len() {
        return Err(FrameLayoutError::Rlp);
    }
    let (payload, rest) = buf.split_at(header.payload_length);
    *buf = rest;
    Ok(payload)
}

/// Checks `run` behind `last`, with `frames` frames before it and room for
/// `left` more transactions; the frames and the room after it.
fn admit(run: FrameRun, last: Option<&FrameRun>, frames: u64, left: u64) -> Result<(u64, u64), FrameLayoutError> {
    if run.count == 0 || run.size == 0 {
        return Err(FrameLayoutError::Zero);
    }
    if run.size > LAYOUT_MAX_FRAME_TXS {
        return Err(FrameLayoutError::FrameTooLarge);
    }
    if last.is_some_and(|last| last.size == run.size) {
        return Err(FrameLayoutError::RunsNotMerged);
    }
    if run.count > LAYOUT_MAX_FRAMES - frames {
        return Err(FrameLayoutError::TooManyFrames);
    }
    // At most 65,536 * 10,000: no overflow in 64 bits.
    let left = left.checked_sub(run.count * run.size).ok_or(FrameLayoutError::Coverage)?;
    Ok((frames + run.count, left))
}

impl FrameLayout {
    /// The layout of frames of these sizes, in body order.
    pub fn from_sizes(sizes: impl IntoIterator<Item = usize>) -> Result<Self, FrameLayoutError> {
        let mut runs: Vec<FrameRun> = Vec::new();
        let mut frames = 0u64;
        for size in sizes {
            let size = size as u64;
            if size == 0 {
                return Err(FrameLayoutError::Zero);
            }
            if size > LAYOUT_MAX_FRAME_TXS {
                return Err(FrameLayoutError::FrameTooLarge);
            }
            if frames == LAYOUT_MAX_FRAMES {
                return Err(FrameLayoutError::TooManyFrames);
            }
            frames += 1;
            let held = runs.len();
            match runs.last_mut() {
                Some(last) if last.size == size => last.count += 1,
                _ if held == LAYOUT_MAX_RUNS => return Err(FrameLayoutError::TooManyRuns),
                _ => runs.push(FrameRun { count: 1, size }),
            }
        }
        Ok(Self { runs })
    }

    /// The layout of a body that is not made of frames: cut into frames of
    /// the maximum size, the last one shorter.
    pub fn cut(txs: usize) -> Result<Self, FrameLayoutError> {
        let max = LAYOUT_MAX_FRAME_TXS as usize;
        let rest = txs % max;
        Self::from_sizes(std::iter::repeat_n(max, txs / max).chain((rest > 0).then_some(rest)))
    }

    /// Decodes the layout of a body of `txs` transactions, refusing anything
    /// but the one way to write it.
    pub fn decode(bytes: &[u8], txs: usize) -> Result<Self, FrameLayoutError> {
        match Self::decode_within(bytes, txs as u64)? {
            (layout, 0) => Ok(layout),
            _ => Err(FrameLayoutError::Coverage),
        }
    }

    /// Decodes a layout of at most `room` transactions; the room left over.
    fn decode_within(bytes: &[u8], room: u64) -> Result<(Self, u64), FrameLayoutError> {
        let mut rest = bytes;
        let list = take_list(&mut rest)?;
        if !rest.is_empty() {
            return Err(FrameLayoutError::Rlp);
        }
        // The runs are counted before anything is allocated for them.
        let (mut items, mut count) = (list, 0usize);
        while !items.is_empty() {
            take_list(&mut items)?;
            count += 1;
            if count > LAYOUT_MAX_RUNS {
                return Err(FrameLayoutError::TooManyRuns);
            }
        }
        let mut runs: Vec<FrameRun> = Vec::with_capacity(count);
        let (mut items, mut frames, mut left) = (list, 0u64, room);
        while !items.is_empty() {
            let mut fields = take_list(&mut items)?;
            let count = u64::decode(&mut fields).map_err(|_| FrameLayoutError::Rlp)?;
            let size = u64::decode(&mut fields).map_err(|_| FrameLayoutError::Rlp)?;
            if !fields.is_empty() {
                return Err(FrameLayoutError::Rlp);
            }
            let run = FrameRun { count, size };
            (frames, left) = admit(run, runs.last(), frames, left)?;
            runs.push(run);
        }
        Ok((Self { runs }, left))
    }

    /// The layout's RLP.
    pub fn encode(&self) -> Vec<u8> {
        let run_len = |run: &FrameRun| run.count.length() + run.size.length();
        let payload_length =
            self.runs.iter().map(|run| Header { list: true, payload_length: run_len(run) }.length_with_payload()).sum();
        let list = Header { list: true, payload_length };
        let mut out = Vec::with_capacity(list.length_with_payload());
        list.encode(&mut out);
        for run in &self.runs {
            Header { list: true, payload_length: run_len(run) }.encode(&mut out);
            run.count.encode(&mut out);
            run.size.encode(&mut out);
        }
        out
    }

    /// The runs, in block order.
    pub fn runs(&self) -> &[FrameRun] {
        &self.runs
    }

    /// Every frame's size, in block order (at most [`LAYOUT_MAX_FRAMES`]).
    pub fn sizes(&self) -> Vec<usize> {
        self.runs.iter().flat_map(|run| std::iter::repeat_n(run.size as usize, run.count as usize)).collect()
    }

    /// The committed root over the bare frame tree's root `top`. An empty
    /// layout is an empty block's: Ethereum's empty root, whatever `top`.
    pub fn committed_root(&self, top: B256) -> B256 {
        if self.runs.is_empty() {
            return alloy_consensus::EMPTY_ROOT_HASH;
        }
        let mut preimage = [0u8; 74];
        preimage[..10].copy_from_slice(FRAME_LAYOUT_DOMAIN);
        preimage[10..42].copy_from_slice(top.as_slice());
        preimage[42..].copy_from_slice(keccak256(self.encode()).as_slice());
        keccak256(preimage)
    }

    /// The committed root over a body's transaction hashes.
    pub fn root_over(&self, tx_hashes: &[B256]) -> Result<B256, FrameLayoutError> {
        if tx_hashes.is_empty() && self.runs.is_empty() {
            return Ok(alloy_consensus::EMPTY_ROOT_HASH);
        }
        let top = crate::frame_tree_root_of(tx_hashes, &self.sizes()).ok_or(FrameLayoutError::Coverage)?;
        Ok(self.committed_root(top))
    }

    /// Checks a body read back from disk against its header, with the layout
    /// stored beside it: `bytes` is a well-formed layout of exactly this body
    /// and the committed root over both is `header_root`.
    pub fn check_body(bytes: &[u8], tx_hashes: &[B256], header_root: B256) -> Result<Self, FrameLayoutError> {
        let layout = Self::decode(bytes, tx_hashes.len())?;
        if layout.root_over(tx_hashes)? != header_root {
            return Err(FrameLayoutError::Root);
        }
        Ok(layout)
    }

    /// Where transaction `index` stands: its frame, the number of frames, its
    /// place in the frame and the frame's size.
    fn place(&self, mut index: u64) -> Option<(u64, u64, u64, u64)> {
        let frames = self.runs.iter().map(|run| run.count).sum();
        let mut before = 0;
        for run in &self.runs {
            let held = run.count * run.size;
            if index < held {
                return Some((before + index / run.size, frames, index % run.size, run.size));
            }
            index -= held;
            before += run.count;
        }
        None
    }
}

/// A proof that one transaction is in a block, from its committed root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrameTxProof {
    /// The transaction's hash.
    pub tx_hash: B256,
    /// Its index in the block.
    pub index: u64,
    /// The siblings up to its frame's root; an odd last node brings none.
    pub in_frame: Vec<B256>,
    /// The siblings from there to the top.
    pub in_block: Vec<B256>,
    /// The layout's RLP.
    pub layout: Vec<u8>,
}

/// The root over `width` leaves of which `node` is number `at`. The path's
/// length and every turn follow from `at` and `width`; any other length is
/// refused.
fn climb(mut node: B256, mut at: u64, mut width: u64, path: &[B256]) -> Result<B256, FrameLayoutError> {
    let mut path = path.iter();
    while width > 1 {
        let sibling =
            if at ^ 1 < width { *path.next().ok_or(FrameLayoutError::Proof)? } else { node };
        let pair = if at & 1 == 0 { [node, sibling] } else { [sibling, node] };
        node = keccak256(pair.concat());
        at /= 2;
        width = width.div_ceil(2);
    }
    if path.next().is_some() { Err(FrameLayoutError::Proof) } else { Ok(node) }
}

/// The siblings of leaf `at` up to the root over `leaves`.
fn siblings(mut leaves: Vec<B256>, mut at: usize) -> Vec<B256> {
    let mut path = Vec::new();
    while leaves.len() > 1 {
        path.extend(leaves.get(at ^ 1));
        leaves = leaves.chunks(2).map(|pair| keccak256([pair[0], *pair.last().unwrap_or(&pair[0])].concat())).collect();
        at /= 2;
    }
    path
}

impl FrameTxProof {
    /// The proof of transaction `index` of the body `tx_hashes` under `layout`.
    pub fn new(layout: &FrameLayout, tx_hashes: &[B256], index: usize) -> Option<Self> {
        let (frame, _, at, _) = layout.place(index as u64)?;
        let (mut roots, mut start, mut in_frame) = (Vec::new(), 0, Vec::new());
        for (k, size) in layout.sizes().into_iter().enumerate() {
            let hashes = tx_hashes.get(start..start + size)?;
            if k as u64 == frame {
                in_frame = siblings(hashes.to_vec(), at as usize);
            }
            roots.push(crate::frame_root(hashes));
            start += size;
        }
        Some(Self {
            tx_hash: *tx_hashes.get(index)?,
            index: index as u64,
            in_frame,
            in_block: siblings(roots, frame as usize),
            layout: layout.encode(),
        })
    }

    /// Checks the proof against a header's transactions root.
    pub fn verify(&self, header_root: B256) -> Result<(), FrameLayoutError> {
        let (layout, _) = FrameLayout::decode_within(&self.layout, u64::MAX)?;
        let (frame, frames, at, size) = layout.place(self.index).ok_or(FrameLayoutError::Proof)?;
        let frame_root = climb(self.tx_hash, at, size, &self.in_frame)?;
        let top = climb(frame_root, frame, frames, &self.in_block)?;
        if layout.committed_root(top) == header_root { Ok(()) } else { Err(FrameLayoutError::Root) }
    }
}

#[cfg(test)]
#[path = "frame_layout_tests.rs"]
mod tests;
