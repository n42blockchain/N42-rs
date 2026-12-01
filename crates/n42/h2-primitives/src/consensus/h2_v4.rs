//! Chain-bound signing domains shared by gov5 and n42-26 H2-v4 consensus.

use alloy_primitives::B256;

const PREFIX: &[u8; 7] = b"N42H2V4";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct H2V4ChainIdentity {
    pub chain_id: u64,
    pub genesis_hash: B256,
}

#[derive(Clone, Copy)]
#[repr(u8)]
enum Phase {
    Proposal = 1,
    Vote = 2,
    Commit = 3,
    Timeout = 4,
    NewView = 5,
    ViewReport = 7,
}

fn base(identity: H2V4ChainIdentity, phase: Phase, view: u64) -> [u8; 56] {
    let mut out = [0u8; 56];
    out[..7].copy_from_slice(PREFIX);
    out[7] = phase as u8;
    out[8..16].copy_from_slice(&identity.chain_id.to_le_bytes());
    out[16..48].copy_from_slice(identity.genesis_hash.as_slice());
    out[48..56].copy_from_slice(&view.to_le_bytes());
    out
}

pub fn proposal_signing_message(
    identity: H2V4ChainIdentity,
    view: u64,
    block_hash: B256,
    changes_hash: B256,
) -> [u8; 120] {
    let mut out = [0u8; 120];
    out[..56].copy_from_slice(&base(identity, Phase::Proposal, view));
    out[56..88].copy_from_slice(block_hash.as_slice());
    out[88..].copy_from_slice(changes_hash.as_slice());
    out
}

pub fn vote_signing_message(identity: H2V4ChainIdentity, view: u64, block_hash: B256) -> [u8; 88] {
    let mut out = [0u8; 88];
    out[..56].copy_from_slice(&base(identity, Phase::Vote, view));
    out[56..].copy_from_slice(block_hash.as_slice());
    out
}

pub fn commit_signing_message(
    identity: H2V4ChainIdentity,
    view: u64,
    block_hash: B256,
    changes_hash: B256,
) -> [u8; 120] {
    let mut out = [0u8; 120];
    out[..56].copy_from_slice(&base(identity, Phase::Commit, view));
    out[56..88].copy_from_slice(block_hash.as_slice());
    out[88..].copy_from_slice(changes_hash.as_slice());
    out
}

pub fn timeout_signing_message(identity: H2V4ChainIdentity, view: u64) -> [u8; 56] {
    base(identity, Phase::Timeout, view)
}

pub fn new_view_signing_message(identity: H2V4ChainIdentity, view: u64) -> [u8; 56] {
    base(identity, Phase::NewView, view)
}

/// The tag of a v1.4 view report (V14-1), after the base domain.
pub const VIEW_REPORT_TAG: &[u8; 10] = b"N42VIEWRPT";

/// The signed preimage of a v1.4 view report (V14-1, phase 7, 130 bytes):
/// `base(7, v_m) ‖ "N42VIEWRPT" ‖ nonce ‖ cert_digest`, where `cert_digest` is
/// `keccak256(cert_kind ‖ changes_hash ‖ cert)`.
pub fn view_report_signing_message(
    identity: H2V4ChainIdentity,
    v_m: u64,
    nonce: B256,
    cert_digest: B256,
) -> [u8; 130] {
    let mut out = [0u8; 130];
    out[..56].copy_from_slice(&base(identity, Phase::ViewReport, v_m));
    out[56..66].copy_from_slice(VIEW_REPORT_TAG);
    out[66..98].copy_from_slice(nonce.as_slice());
    out[98..].copy_from_slice(cert_digest.as_slice());
    out
}
