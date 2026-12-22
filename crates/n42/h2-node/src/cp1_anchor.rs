// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! CP1 start: the lock and the view of a validator whose datadir was
//! initialised from a snapshot bundle.
//!
//! `n42-init-snapshot init --bundle <dir> --consensus-datadir <dir>` checks
//! the bundle's `commit-qc.bin` (the SYNC §5.2 `commit_qc/1` payload: the
//! anchor `CommitQC` on a block in P+1..=P+256 and the headers from its block
//! down) and copies it into the validator's datadir as [`ANCHOR_QC_FILE`].
//! At start, a validator with no consensus journal re-verifies that QC and,
//! when it verifies, takes it as its lock and enters `qc.view + 1` through the
//! engine's journalled QC jump, so the V14-1 entry record is durable before
//! anything is signed. Without it every member of a fleet started from one
//! bundle sits at view 1 with nobody ahead to pull a QC from, and only TCs
//! move the view.
//!
//! Rules (agreed with n42-26, which seeds the same way):
//! - start view = anchor QC view + 1, the lock = the anchor QC; the last
//!   committed QC is untouched;
//! - the anchor verifies under the set of its exact view (the genesis set on
//!   profile 1) in the Commit domain over the zero changes hash (H2-v4);
//! - (rs) the anchor is bound to this node's snapshot: its QC names, or its
//!   headers (linked down from the QC's block) hold, the execution layer's
//!   head as the execution layer reports it at start. A valid anchor of
//!   another bundle, pivot or chain under the same keys is refused;
//! - an anchor with headers has gov5's bundle shape around the pivot P (the
//!   execution layer's head): its QC names A in P+1..=P+256, the headers run
//!   from A down to exactly max(P-255, 1), 257 to 512 of them, a contiguous
//!   parent-hash chain (gov5 `internal/snapshotjoin/anchor.go`). The wire
//!   `commit_qc/1` reply's 256-header bound does not apply to the file;
//! - (rs) the file is bounded ([`MAX_ANCHOR_BYTES`]) before it is read, and
//!   any read error other than its absence is logged, never fatal;
//! - a journal present means no seeding: the journal wins;
//! - an anchor that does not decode or verify is refused (logged) and the
//!   node starts as without one;
//! - the vote floor is unchanged: entering a view is not signing.

use std::path::Path;

use alloy_primitives::B256;
use n42_h2_consensus::{ConsensusEngine, SyncQcVerdict};
use n42_h2_consensus::N42Header;
use n42_h2_net::sync_v11::bodies::MAX_HEADER_BYTES;
use n42_h2_net::sync_v11::commit_qc::{check_commit_qc_capped, CommitQcRequest, MAX_QC_BYTES};
use n42_h2_primitives::consensus::QcDomain;

/// The anchor's file name in the validator's datadir: the bundle's
/// `commit-qc.bin`, byte for byte.
pub const ANCHOR_QC_FILE: &str = "cp1-anchor-qc.bin";

/// How many headers at and below the pivot P a bundle anchor carries: the
/// 256 block hashes `BLOCKHASH` reads while P+1 executes (gov5
/// `internal/snapshotjoin/anchor.go`, `AncestorHeaders`).
pub const ANCESTOR_HEADERS: u64 = 256;

/// How far above the pivot P a bundle anchor's QC may name its block:
/// P+1..=P+256 (gov5 `internal/snapshotjoin/anchor.go`, `MaxAnchorAhead`).
pub const MAX_ANCHOR_AHEAD: u64 = 256;

/// The most headers a bundle anchor carries: from A <= P+[`MAX_ANCHOR_AHEAD`]
/// down to max(P-255, 1), so 257 to 512. More than the wire `commit_qc/1`
/// reply's 256 (`MAX_COMMIT_QC_HEADERS`), which bounds the wire only.
pub const MAX_BUNDLE_ANCHOR_HEADERS: usize = (MAX_ANCHOR_AHEAD + ANCESTOR_HEADERS) as usize;

/// The largest anchor file read: a `commit_qc/1`-layout payload with
/// [`MAX_BUNDLE_ANCHOR_HEADERS`] headers at the wire's per-header and QC
/// bounds. A larger file is refused unread.
pub const MAX_ANCHOR_BYTES: u64 =
    (4 + MAX_QC_BYTES + 2 + MAX_BUNDLE_ANCHOR_HEADERS * (4 + MAX_HEADER_BYTES as usize)) as u64;

/// The lowest header a bundle anchor of `pivot` carries: exactly
/// max(P-255, 1) (gov5 `internal/snapshotjoin/anchor.go`, `AnchorLow`).
pub fn anchor_low(pivot: u64) -> u64 {
    pivot.saturating_add(1).saturating_sub(ANCESTOR_HEADERS).max(1)
}

/// gov5's bundle anchor shape (`checkAnchorShape`) over headers that
/// already decoded as a descending parent-hash chain from the QC's block:
/// the top (the QC's block A) is in P+1..=P+[`MAX_ANCHOR_AHEAD`] and the
/// lowest is exactly [`anchor_low`]`(P)`.
fn check_bundle_shape(headers: &[(B256, N42Header)], pivot: u64) -> Result<(), String> {
    let (Some((_, top)), Some((_, low))) = (headers.first(), headers.last()) else {
        return Err("no headers".to_owned());
    };
    let (first, last) = (pivot.saturating_add(1), pivot.saturating_add(MAX_ANCHOR_AHEAD));
    if top.number < first || top.number > last {
        return Err(format!("the QC names block {}, it must name a block in {first}..={last}", top.number));
    }
    let want = anchor_low(pivot);
    if low.number != want {
        return Err(format!("the headers run down to block {}, they must run to exactly max(P-255, 1) = {want}", low.number));
    }
    Ok(())
}

/// What [`seed_from_anchor`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnchorSeed {
    /// No anchor file: a node not started from a bundle.
    NoAnchor,
    /// A journal was found: it decides the start, the anchor is not read.
    JournalPresent,
    /// The anchor does not decode, verify or belong to this node's
    /// snapshot; nothing changed.
    Refused(String),
    /// The anchor verified, but the view entry could not be journalled (or
    /// the view is already past the anchor): the view did not move, so the
    /// node is not seeded. AM48 F8: on a failed write the lock is not raised
    /// either (it follows the entry's write); a view already past the anchor
    /// raises it in place.
    LockedNotEntered {
        /// The anchor QC's view.
        qc_view: u64,
        /// Why the entry was not made.
        reason: String,
    },
    /// Locked on the anchor QC of `qc_view` and entered `view`.
    Seeded {
        /// The anchor QC's view.
        qc_view: u64,
        /// The view entered (`qc_view + 1`).
        view: u64,
    },
}

/// Reads [`ANCHOR_QC_FILE`] from `datadir`: `Ok(None)` when there is none;
/// `Err` (the caller logs it and starts without the anchor) for a file over
/// [`MAX_ANCHOR_BYTES`], checked before it is read, or any other read error.
pub fn read_anchor(datadir: &Path) -> Result<Option<Vec<u8>>, String> {
    use std::io::Read as _;
    let path = datadir.join(ANCHOR_QC_FILE);
    let file = match std::fs::File::open(&path) {
        Ok(file) => file,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(format!("{}: {err}", path.display())),
    };
    let len = file.metadata().map_err(|err| format!("{}: {err}", path.display()))?.len();
    if len > MAX_ANCHOR_BYTES {
        return Err(format!("{}: {len} bytes, over the {MAX_ANCHOR_BYTES}-byte bound", path.display()));
    }
    // Bounded again while reading: the file may grow after the check.
    let mut bytes = Vec::with_capacity(len as usize);
    file.take(MAX_ANCHOR_BYTES + 1).read_to_end(&mut bytes).map_err(|err| format!("{}: {err}", path.display()))?;
    if bytes.len() as u64 > MAX_ANCHOR_BYTES {
        return Err(format!("{}: over the {MAX_ANCHOR_BYTES}-byte bound", path.display()));
    }
    Ok(Some(bytes))
}

/// The `commit_qc/1`-layout payload of `qc` with `headers` (RLP, the QC's
/// block first, at most [`MAX_BUNDLE_ANCHOR_HEADERS`]), as a bundle's
/// `commit-qc.bin` holds it.
pub fn encode_anchor_payload(
    qc: &n42_h2_primitives::consensus::QuorumCertificate,
    headers: Vec<alloy_primitives::Bytes>,
) -> Result<Vec<u8>, String> {
    encode_anchor_payload_capped(qc, headers, MAX_BUNDLE_ANCHOR_HEADERS)
}

fn encode_anchor_payload_capped(
    qc: &n42_h2_primitives::consensus::QuorumCertificate,
    headers: Vec<alloy_primitives::Bytes>,
    max_headers: usize,
) -> Result<Vec<u8>, String> {
    let wire = n42_h2_consensus::wire_bridge::qc_to_wire(qc).map_err(|e| e.to_string())?;
    let qc = n42_h2_wire::h2_wire::encode_h2_qc(&wire).map_err(|e| e.to_string())?;
    n42_h2_net::sync_v11::commit_qc::CommitQcResponse { qc, headers }.encode_capped(max_headers)
}

/// Seeds `engine`'s lock and view from the anchor `payload` (a `commit_qc/1`
/// payload) when `journal_present` is false. `snapshot_head` is the
/// execution layer's head `(number, hash)` as it reports it: the anchor is
/// this node's only when its QC names that block or its headers (linked down
/// from the QC's block) hold it. An anchor of another bundle, pivot or chain
/// (even one signed by the same keys) would put the node in a wrong view and
/// is refused; with no head known the anchor is refused too. Call it once
/// the engine is configured (signing profile, validator set rules,
/// rotation, restored entry certificates) and before it signs anything.
pub fn seed_from_anchor(
    engine: &mut ConsensusEngine,
    payload: Option<&[u8]>,
    journal_present: bool,
    snapshot_head: Option<(u64, B256)>,
) -> AnchorSeed {
    if journal_present {
        return AnchorSeed::JournalPresent;
    }
    let Some(payload) = payload else {
        return AnchorSeed::NoAnchor;
    };
    // The bundle file's bound (up to 512 headers), not the wire reply's 256;
    // the same decode and hash-chain checks as a wire reply.
    let checked = match check_commit_qc_capped(&CommitQcRequest::HIGHEST, payload, MAX_BUNDLE_ANCHOR_HEADERS) {
        Ok(checked) => checked,
        Err(err) => return AnchorSeed::Refused(format!("does not decode: {err}")),
    };
    let Some((head_number, head_hash)) = snapshot_head else {
        return AnchorSeed::Refused("the execution layer's head is not known: the anchor cannot be bound to it".to_owned());
    };
    // With headers, the anchor is a bundle's: the execution layer's head is
    // its pivot P, and the headers have gov5's shape around it.
    if !checked.headers.is_empty()
        && let Err(err) = check_bundle_shape(&checked.headers, head_number)
    {
        return AnchorSeed::Refused(format!("not a bundle anchor of pivot {head_number}: {err}"));
    }
    let names_head = checked.qc.block_hash == head_hash
        || checked.headers.iter().any(|(hash, header)| *hash == head_hash && header.number == head_number);
    if !names_head {
        return AnchorSeed::Refused(format!(
            "not this node's snapshot: neither the QC (block {}) nor its {} headers reach the execution layer's head, block {head_number} {head_hash}",
            checked.qc.block_hash,
            checked.headers.len()
        ));
    }
    let qc = match engine.verify_sync_anchor_qc(&checked.qc) {
        SyncQcVerdict::Anchor(qc) => qc,
        SyncQcVerdict::Genesis => return AnchorSeed::Refused("the genesis QC anchors nothing".to_owned()),
        SyncQcVerdict::PrepareDomain => {
            return AnchorSeed::Refused("verifies only in the prepare domain, not as a CommitQC".to_owned())
        }
        SyncQcVerdict::UnknownSet => {
            return AnchorSeed::Refused(format!("no validator set is known for view {}", checked.qc.view))
        }
        SyncQcVerdict::Invalid(err) => return AnchorSeed::Refused(format!("does not verify: {err}")),
    };
    match engine.adopt_verified_qc_and_enter(&qc, Some(QcDomain::Commit(B256::ZERO))) {
        Ok((_, true)) => AnchorSeed::Seeded { qc_view: qc.view, view: engine.current_view() },
        Ok((_, false)) => AnchorSeed::LockedNotEntered {
            qc_view: qc.view,
            reason: format!("view {} is already past it", engine.current_view()),
        },
        Err(err) => AnchorSeed::LockedNotEntered {
            qc_view: qc.view,
            reason: format!("{}: {err}", crate::settlement_start::ENTRY_WRITE_FAILED),
        },
    }
}

/// The anchor's `CommitQC` and its hash-chained headers, for the
/// committed-head rule (which re-verifies the QC in full): `None` when the
/// payload does not decode or the QC is not a commit anchor here. Call it
/// only for an anchor [`seed_from_anchor`] took (seeded or locked).
pub fn anchor_commit(
    engine: &ConsensusEngine,
    payload: &[u8],
) -> Option<(n42_h2_primitives::consensus::QuorumCertificate, Vec<(B256, N42Header)>)> {
    let checked = check_commit_qc_capped(&CommitQcRequest::HIGHEST, payload, MAX_BUNDLE_ANCHOR_HEADERS).ok()?;
    match engine.verify_sync_anchor_qc(&checked.qc) {
        SyncQcVerdict::Anchor(qc) => Some((*qc, checked.headers)),
        _ => None,
    }
}

#[cfg(test)]
#[path = "cp1_anchor_tests.rs"]
mod tests;
