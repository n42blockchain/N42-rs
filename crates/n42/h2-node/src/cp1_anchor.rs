// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! CP1 start: the lock and the view of a validator whose datadir was
//! initialised from a snapshot bundle.
//!
//! `n42-init-snapshot init --bundle <dir> --consensus-datadir <dir>` checks
//! the bundle's `commit-qc.bin` (the SYNC §5.2 `commit_qc/1` payload: the
//! anchor `CommitQC` on block P+1 and the headers from its block down) and copies it into the validator's datadir as [`ANCHOR_QC_FILE`].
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
//!   execution layer's head): its QC names exactly A = P+1 (an anchor on
//!   P+2 or later is refused, as gov5 and n42-26 do since 2026-12-22), the headers run
//!   from A down to exactly max(P-255, 1), 257 to 512 of them, a contiguous
//!   parent-hash chain (gov5 `internal/snapshotjoin/anchor.go`). The wire
//!   `commit_qc/1` reply's 256-header bound does not apply to the file;
//! - (rs) the file is bounded ([`MAX_ANCHOR_BYTES`]) before it is read, and
//!   any read error other than its absence is logged, never fatal;
//! - a journal present means no seeding: the journal decides the view. Its
//!   lock is raised to the anchor's `CommitQC`, re-verified
//!   ([`lock_from_anchor`]), when that is above the restored lock: until the
//!   node's first durable lock the seed's lock is on disk only through the
//!   entry certificate, so a restart would otherwise come back at lock 0.
//!   An anchor that verifies but could not be adopted (the entry write
//!   failed) refuses the start ([`AnchorSeed::LockBelowAnchor`]); one that
//!   does not decode or verify leaves the journal's lock
//!   ([`AnchorSeed::Unusable`]);
//! - the QC of the journalled entry certificate, by the domain it *verifies*
//!   in (ruling 49), whatever the record says. A `CommitQC` raises the lock
//!   at every start with a journal, its block held here or not
//!   ([`lock_from_entry_commit`]): a quorum made that block durable before it
//!   signed (AM35), so its body exists. This is also what holds the anchor's
//!   lock when the anchor file is gone or damaged. A `PrepareQC`'s block may
//!   be durable nowhere (a power cut before the body reached any disk), and a
//!   set with too many members locked on such a block never commits again:
//!   [`lock_from_entry`] raises the lock to it later in the start, and only
//!   when the block and its ancestors are held here durably and verified
//!   (`H2Service::restore_block_journal`). Until the lock reaches it the
//!   certificate is not sent on either (ruling 52,
//!   [`ConsensusEngine::withheld_entry`]);
//! - a seed whose entry write fails refuses the start
//!   ([`AnchorSeed::EntryWriteFailed`]): the lock would stay below the anchor;
//! - an anchor that does not decode or verify is refused (logged) and the
//!   node starts as without one;
//! - the vote floor is unchanged: entering a view is not signing.

use std::path::Path;

use alloy_primitives::B256;
use n42_h2_consensus::{ConsensusEngine, QcCarrier, SyncQcVerdict};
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

/// gov5's `MaxAnchorAhead` (`internal/snapshotjoin/anchor.go`): it sizes the
/// file bound ([`MAX_BUNDLE_ANCHOR_HEADERS`]) only. The anchor itself must
/// name exactly P+1 ([`check_bundle_shape`]).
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
/// the top (the QC's block A) is exactly P+1 and the lowest is exactly
/// [`anchor_low`]`(P)`.
pub(crate) fn check_bundle_shape(headers: &[(B256, N42Header)], pivot: u64) -> Result<(), String> {
    let (Some((_, top)), Some((_, low))) = (headers.first(), headers.last()) else {
        return Err("no headers".to_owned());
    };
    let next = pivot.saturating_add(1);
    if top.number != next {
        return Err(format!("the QC names block {}, it must name exactly P+1 = {next}", top.number));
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
    /// A journal was found and no anchor was given: the journal decides the
    /// start.
    JournalPresent,
    /// A journal was found, and the lock was raised to the anchor `CommitQC`
    /// of `qc_view`, verified again.
    LockRaised {
        /// The anchor QC's view.
        qc_view: u64,
    },
    /// A journal was found, and its lock is at or above the verified anchor
    /// `CommitQC` of `qc_view`: nothing changed.
    NotNeeded {
        /// The anchor QC's view.
        qc_view: u64,
    },
    /// A journal was found, and the anchor does not decode or does not verify
    /// as a `CommitQC` here: the journal's lock stands.
    Unusable(String),
    /// The anchor does not decode, verify or belong to this node's
    /// snapshot; nothing changed.
    Refused(String),
    /// The anchor verified, but the view is already past it: the lock is
    /// raised in place, the view does not move.
    LockedNotEntered {
        /// The anchor QC's view.
        qc_view: u64,
        /// Why the entry was not made.
        reason: String,
    },
    /// The anchor verified, but its view entry could not be journalled:
    /// AM48 F8 leaves the view and the lock as they were, below the anchor.
    /// The node must not start.
    EntryWriteFailed {
        /// The anchor QC's view.
        qc_view: u64,
        /// The write's error.
        reason: String,
    },
    /// A journal was found and the datadir's anchor `CommitQC` verifies, but
    /// the lock is still below it (adopting it failed): the node must not
    /// start (it would vote as if it had never seen the anchor).
    LockBelowAnchor {
        /// The lock's view after the journal was restored.
        lock_view: u64,
        /// The view of the verified anchor `CommitQC`.
        anchor_view: u64,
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
        return payload.map_or(AnchorSeed::JournalPresent, |payload| lock_from_anchor(engine, payload));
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
        SyncQcVerdict::Void => return AnchorSeed::Refused(format!("view {} is void on this chain", checked.qc.view)),
        SyncQcVerdict::Invalid(err) => return AnchorSeed::Refused(format!("does not verify: {err}")),
    };
    match engine.adopt_verified_qc_and_enter(&qc, Some(QcDomain::Commit(B256::ZERO))) {
        Ok((_, true)) => AnchorSeed::Seeded { qc_view: qc.view, view: engine.current_view() },
        Ok((_, false)) => AnchorSeed::LockedNotEntered {
            qc_view: qc.view,
            reason: format!("view {} is already past it", engine.current_view()),
        },
        Err(err) => AnchorSeed::EntryWriteFailed { qc_view: qc.view, reason: err.to_string() },
    }
}

/// On a start with a journal: raises the lock to the datadir's anchor
/// `CommitQC` when it verifies (the seed's check without the head binding:
/// the execution layer has moved on since) and is above the lock, as the
/// seed adopts it: below the view in place, otherwise by a journalled entry
/// of its view + 1. [`AnchorSeed::LockBelowAnchor`] when it
/// verifies but the lock stays below it; an anchor that does not decode or
/// verify is logged and changes nothing ([`AnchorSeed::Unusable`]).
pub fn lock_from_anchor(engine: &mut ConsensusEngine, payload: &[u8]) -> AnchorSeed {
    let checked = match check_commit_qc_capped(&CommitQcRequest::HIGHEST, payload, MAX_BUNDLE_ANCHOR_HEADERS) {
        Ok(checked) => checked,
        Err(err) => {
            tracing::warn!(target: "n42.h2.node", %err, "the CP1 anchor does not decode; the journal's lock stands");
            return AnchorSeed::Unusable(format!("does not decode: {err}"));
        }
    };
    let qc = match engine.verify_sync_anchor_qc(&checked.qc) {
        SyncQcVerdict::Anchor(qc) => *qc,
        verdict => {
            tracing::warn!(target: "n42.h2.node", qc_view = checked.qc.view, ?verdict,
                "the CP1 anchor does not verify as a CommitQC here; the journal's lock stands");
            return AnchorSeed::Unusable(format!("the QC of view {} does not verify as a CommitQC: {verdict:?}", checked.qc.view));
        }
    };
    let before = engine.locked_qc().view;
    if qc.view <= before {
        return AnchorSeed::NotNeeded { qc_view: qc.view };
    }
    // The seed's adoption: the entry, when there is one, journalled with
    // the anchor's Commit domain.
    match engine.adopt_verified_qc_and_enter(&qc, Some(QcDomain::Commit(B256::ZERO))) {
        Ok((_, entered)) => tracing::info!(target: "n42.h2.node", from = before, to = engine.locked_qc().view,
            view = engine.current_view(), entered, "lock raised to the CP1 anchor CommitQC"),
        Err(err) => tracing::warn!(target: "n42.h2.node", qc_view = qc.view, %err,
            "the CP1 anchor CommitQC could not be adopted as the lock"),
    }
    let lock_view = engine.locked_qc().view;
    if lock_view < qc.view {
        return AnchorSeed::LockBelowAnchor { lock_view, anchor_view: qc.view };
    }
    AnchorSeed::LockRaised { qc_view: qc.view }
}

/// The block of the anchor file in `datadir`, as far as it decodes; the QC is
/// not verified here.
pub(crate) fn anchor_block(datadir: &Path) -> Option<B256> {
    let payload = read_anchor(datadir).ok().flatten()?;
    let checked = check_commit_qc_capped(&CommitQcRequest::HIGHEST, &payload, MAX_BUNDLE_ANCHOR_HEADERS).ok()?;
    Some(B256::from(checked.qc.block_hash))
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

/// On a start with a journal: raises the lock to the journalled entry
/// certificate's QC ([`ConsensusEngine::entry_qc_above_lock`]) when that
/// verifies as a `CommitQC` of its view's set, checked here in full whatever
/// domain the record names, and whether or not its block is held here
/// (ruling 49 (b)). Never lowers the lock. Returns the view the lock was
/// raised to; `None` when it stands (a QC that is no verified `CommitQC` is
/// left to [`lock_from_entry`]).
pub fn lock_from_entry_commit(engine: &mut ConsensusEngine) -> Option<u64> {
    let qc = engine.entry_qc_above_lock()?.clone();
    let before = engine.locked_qc().view;
    if let Err(reason) = engine.verify_commit_qc_strict(&qc) {
        tracing::info!(target: "n42.h2.node", lock_view = before, qc_view = qc.view, block = %qc.block_hash, reason,
            "the journalled entry certificate's QC is above the restored lock and is not a verified CommitQC; the lock stands unless its block proves durable and verified here");
        return None;
    }
    // A view report names the QC's kind by this: a wrong record is corrected.
    engine.correct_qc_domain(&qc, QcDomain::Commit(B256::ZERO));
    match engine.adopt_verified_qc_by(&qc, QcCarrier::AboveView) {
        Ok(adoption) if adoption.lock_moved() => {
            tracing::info!(target: "n42.h2.node", from = before, to = qc.view, block = %qc.block_hash, ?adoption,
                "lock raised to the journalled entry certificate's CommitQC");
            Some(qc.view)
        }
        // Not reached by a restored engine, whose view is above its entry
        // QC's: the lock is raised in place, with nothing to write.
        outcome => {
            tracing::error!(target: "n42.h2.node", qc_view = qc.view, ?outcome,
                "the journalled entry certificate's CommitQC could not be adopted as the lock");
            None
        }
    }
}

/// On a start with a journal: raises the lock to the journalled entry
/// certificate's QC ([`ConsensusEngine::entry_qc_above_lock`]), re-verified
/// against its view's set, when that QC certifies `held`: a block the caller
/// established to be durable and verified on this node, its ancestors
/// included (ruling 49). A QC on any other block leaves the
/// lock as restored. Never lowers the lock. Returns the view the lock was
/// raised to; `None` when nothing was raised (a QC that does not verify is
/// logged).
pub fn lock_from_entry(engine: &mut ConsensusEngine, held: B256) -> Option<u64> {
    let qc = engine.entry_qc_above_lock()?.clone();
    if qc.block_hash != held {
        return None;
    }
    let before = engine.locked_qc().view;
    match engine.adopt_qc_by(&qc, QcCarrier::AboveView) {
        Ok(adoption) if adoption.lock_moved() => {
            tracing::info!(target: "n42.h2.node", from = before, to = qc.view, ?adoption,
                "lock raised to the journalled entry certificate's QC");
            Some(qc.view)
        }
        Ok(adoption) => {
            tracing::warn!(target: "n42.h2.node", qc_view = qc.view, ?adoption,
                "the journalled entry certificate's QC was not adopted as the lock");
            None
        }
        Err(err) => {
            tracing::warn!(target: "n42.h2.node", qc_view = qc.view, %err,
                "the journalled entry certificate's QC could not be adopted as the lock");
            None
        }
    }
}

#[cfg(test)]
#[path = "cp1_anchor_tests.rs"]
mod tests;
