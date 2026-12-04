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
//! - a journal present means no seeding: the journal wins;
//! - an anchor that does not decode or verify is refused (logged) and the
//!   node starts as without one;
//! - the vote floor is unchanged: entering a view is not signing.

use std::path::Path;

use alloy_primitives::B256;
use n42_h2_consensus::{ConsensusEngine, SyncQcVerdict};
use n42_h2_net::sync_v11::commit_qc::{check_commit_qc, CommitQcRequest};
use n42_h2_primitives::consensus::QcDomain;

/// The anchor's file name in the validator's datadir: the bundle's
/// `commit-qc.bin`, byte for byte.
pub const ANCHOR_QC_FILE: &str = "cp1-anchor-qc.bin";

/// What [`seed_from_anchor`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnchorSeed {
    /// No anchor file: a node not started from a bundle.
    NoAnchor,
    /// A journal was found: it decides the start, the anchor is not read.
    JournalPresent,
    /// The anchor does not decode or verify; nothing changed.
    Refused(String),
    /// Locked on the anchor QC of `qc_view` and entered `view`.
    Seeded {
        /// The anchor QC's view.
        qc_view: u64,
        /// The view entered (`qc_view + 1`).
        view: u64,
    },
}

/// Reads [`ANCHOR_QC_FILE`] from `datadir`: `None` when there is none.
pub fn read_anchor(datadir: &Path) -> std::io::Result<Option<Vec<u8>>> {
    match std::fs::read(datadir.join(ANCHOR_QC_FILE)) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err),
    }
}

/// The `commit_qc/1` payload of `qc` with `headers` (RLP, the QC's block
/// first), as a bundle's `commit-qc.bin` holds it.
pub fn encode_anchor_payload(
    qc: &n42_h2_primitives::consensus::QuorumCertificate,
    headers: Vec<alloy_primitives::Bytes>,
) -> Result<Vec<u8>, String> {
    let wire = n42_h2_consensus::wire_bridge::qc_to_wire(qc).map_err(|e| e.to_string())?;
    let qc = n42_h2_wire::h2_wire::encode_h2_qc(&wire).map_err(|e| e.to_string())?;
    n42_h2_net::sync_v11::commit_qc::CommitQcResponse { qc, headers }.encode()
}

/// Seeds `engine`'s lock and view from the anchor `payload` (a `commit_qc/1`
/// payload) when `journal_present` is false. Call it once the engine is
/// configured (signing profile, validator set rules, rotation, restored
/// entry certificates) and before it signs anything.
pub fn seed_from_anchor(engine: &mut ConsensusEngine, payload: Option<&[u8]>, journal_present: bool) -> AnchorSeed {
    if journal_present {
        return AnchorSeed::JournalPresent;
    }
    let Some(payload) = payload else {
        return AnchorSeed::NoAnchor;
    };
    let checked = match check_commit_qc(&CommitQcRequest::HIGHEST, payload) {
        Ok(checked) => checked,
        Err(err) => return AnchorSeed::Refused(format!("does not decode: {err}")),
    };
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
        Ok((_, false)) => AnchorSeed::Refused(format!(
            "the anchor QC of view {} is not above view {}",
            qc.view,
            engine.current_view()
        )),
        Err(err) => AnchorSeed::Refused(format!("the entry write failed: {err}")),
    }
}

#[cfg(test)]
#[path = "cp1_anchor_tests.rs"]
mod tests;
