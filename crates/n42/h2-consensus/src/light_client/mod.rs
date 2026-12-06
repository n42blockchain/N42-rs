// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Light client proof v1 (`docs/spec/LIGHT_CLIENT_PROOF_V1.md`): a proof
//! that a header is final on a Profile-1 chain, and optionally that some
//! account or storage values are in the state a final header commits to.
//!
//! ```text
//! "N42L" ‖ scheme u8 (1) ‖ chain_id u64 ‖ genesis_hash 32 ‖ changes_hash 32 (zero)
//!   ‖ commit_qc/1 payload (qc_len u32 ‖ qc ‖ header_count u16 ‖ headers)
//!   ‖ state_count u16 ‖ state_count × StateEntry
//! ```
//!
//! [`LightClientProofV1::verify`] runs the spec's §4 in its order: the pins,
//! Rule A before any pairing, a strict decode, the header chain
//! ([`crate::commit_qc_chain::check_commit_qc_links`], the sync client's
//! check with the view required), the quorum, the Commit-domain aggregate
//! (a Vote-domain one is a PrepareQC and refused as such), then the state
//! proofs ([`state`]). Every refusal carries one of the §6 tags.

pub mod state;

use alloy_primitives::{Address, B256};
use n42_h2_primitives::bls::{AggregateSignature, BlsPublicKey, BlsSignature};
use n42_h2_wire::h2_v4::{commit_signing_message, vote_signing_message, H2V4ChainIdentity};
use n42_h2_wire::h2_wire::{H2QuorumCertificate, H2WireError};

use crate::commit_qc_chain::{
    check_commit_qc_links, decode_commit_qc_response, CommitQcChainError, CommitQcResponse, MAX_COMMIT_QC_HEADERS,
};
use crate::h2_finality::canonical_signer_indices;
use crate::header_profile::N42Header;
use crate::{ValidatorInfo, ValidatorSet};

pub use state::{ProvenState, StateEntry, StateKind, StateValue};

/// The container's magic.
pub const LIGHT_CLIENT_PROOF_MAGIC: [u8; 4] = *b"N42L";
/// Scheme 1: BLS12-381 min-pk, the H2-v4 POP ciphersuite, the fixed genesis set.
pub const LIGHT_CLIENT_SCHEME_V1: u8 = 1;
/// The most headers a proof carries (the `commit_qc/1` wire cap).
pub const LIGHT_CLIENT_MAX_HEADERS: usize = MAX_COMMIT_QC_HEADERS;
/// magic, scheme, chain id, genesis hash, changes hash.
const FIXED_LEN: usize = 4 + 1 + 8 + 32 + 32;

/// The §6 error tags, one per refusal class.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LightClientErrorTag {
    /// The container, a pin, or a strict decode.
    Format,
    /// A non-zero changes hash (Rule A), refused before any pairing.
    RuleA,
    /// The header chain: the QC's block, the parent links, the view bound.
    Link,
    /// Fewer signers than `n - f`.
    Quorum,
    /// A signer bitmap that is not canonical for the pinned set.
    Bitmap,
    /// The aggregate does not verify in the Commit domain.
    BadSignature,
    /// The aggregate verifies in the Vote domain: a PrepareQC, not finality.
    PrepareDomain,
    /// A state entry.
    State,
}

impl LightClientErrorTag {
    /// The tag as the shared vectors spell it.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Format => "format",
            Self::RuleA => "rule_a",
            Self::Link => "link",
            Self::Quorum => "quorum",
            Self::Bitmap => "bitmap",
            Self::BadSignature => "bad_signature",
            Self::PrepareDomain => "prepare_domain",
            Self::State => "state",
        }
    }
}

impl std::fmt::Display for LightClientErrorTag {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Why a proof is refused: a §6 tag and a reason for people.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{tag}: {reason}")]
pub struct LightClientError {
    /// The §6 tag.
    pub tag: LightClientErrorTag,
    /// What was wrong.
    pub reason: String,
}

impl LightClientError {
    fn new(tag: LightClientErrorTag, reason: impl Into<String>) -> Self {
        Self { tag, reason: reason.into() }
    }

    fn format(reason: impl Into<String>) -> Self {
        Self::new(LightClientErrorTag::Format, reason)
    }

    /// The tag as the shared vectors spell it.
    pub const fn tag_str(&self) -> &'static str {
        self.tag.as_str()
    }
}

/// What a client trusts from its own build: the chain id, the genesis hash
/// and the genesis validator set in genesis order (§1, §4 "What v1 does
/// not give" (ii)).
#[derive(Debug, Clone)]
pub struct LightClientPins {
    /// The chain id.
    pub chain_id: u64,
    /// The genesis hash `G`.
    pub genesis_hash: B256,
    set: ValidatorSet,
}

impl LightClientPins {
    /// Pins over the genesis keys (48-byte compressed G1, genesis order),
    /// `f = floor((n-1)/3)`. A key that is not a valid G1 point, or listed
    /// twice, is refused.
    pub fn new(chain_id: u64, genesis_hash: B256, keys: &[[u8; 48]]) -> Result<Self, String> {
        let infos = keys
            .iter()
            .enumerate()
            .map(|(i, key)| {
                BlsPublicKey::from_bytes(key)
                    .map(|bls_public_key| ValidatorInfo { address: Address::ZERO, bls_public_key, p2p_peer_id: None })
                    .map_err(|e| format!("genesis key {i}: {e}"))
            })
            .collect::<Result<Vec<_>, _>>()?;
        if infos.is_empty() {
            return Err("no genesis keys".to_owned());
        }
        let f = ValidatorSet::max_fault_tolerance_for_len(infos.len());
        let set = ValidatorSet::try_new(&infos, f).map_err(|e| e.to_string())?;
        Ok(Self { chain_id, genesis_hash, set })
    }

    /// `n`.
    pub fn validator_count(&self) -> usize {
        self.set.len() as usize
    }

    /// `q = n - f`.
    pub fn quorum(&self) -> usize {
        self.set.quorum_size()
    }

    fn identity(&self) -> H2V4ChainIdentity {
        H2V4ChainIdentity { chain_id: self.chain_id, genesis_hash: self.genesis_hash }
    }
}

/// A proof's container, decoded: the fixed fields, the rest undecoded until
/// [`LightClientProofV1::verify`] (whose order the spec fixes: the pins and
/// Rule A come before the strict decode).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LightClientProofV1 {
    /// The scheme byte (1).
    pub scheme: u8,
    /// The chain id the proof names.
    pub chain_id: u64,
    /// The genesis hash the proof names.
    pub genesis_hash: B256,
    /// The changes hash (zero in scheme 1).
    pub changes_hash: B256,
    body: Vec<u8>,
}

/// A verified proof.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    /// The QC's view.
    pub qc_view: u64,
    /// Every header of the chain, `(hash, number)`, the QC's block first;
    /// all are final. The last is the target.
    pub final_headers: Vec<(B256, u64)>,
    /// The same headers, decoded (a phone reads `parentHash` and
    /// `receiptsRoot` of the target, §5.1).
    pub headers: Vec<N42Header>,
    /// The proven state values, in the proof's order.
    pub state: Vec<ProvenState>,
}

impl Verified {
    /// The target `T`, `(hash, number)`: the lowest header.
    pub fn target(&self) -> (B256, u64) {
        // `verify` refuses a proof without headers.
        self.final_headers.last().copied().unwrap_or_default()
    }
}

/// Builds a proof's bytes from its parts. `chain` is a `commit_qc/1`
/// payload ([`CommitQcResponse::encode`]).
pub fn encode_light_client_proof_v1(
    chain_id: u64,
    genesis_hash: B256,
    changes_hash: B256,
    chain: &[u8],
    entries: &[StateEntry],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(FIXED_LEN + chain.len() + 2);
    out.extend_from_slice(&LIGHT_CLIENT_PROOF_MAGIC);
    out.push(LIGHT_CLIENT_SCHEME_V1);
    out.extend_from_slice(&chain_id.to_le_bytes());
    out.extend_from_slice(genesis_hash.as_slice());
    out.extend_from_slice(changes_hash.as_slice());
    out.extend_from_slice(chain);
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    for entry in entries {
        entry.encode_into(&mut out);
    }
    out
}

impl LightClientProofV1 {
    /// Reads the container: the magic, a known scheme, the fixed fields.
    pub fn decode(bytes: &[u8]) -> Result<Self, LightClientError> {
        if bytes.len() < FIXED_LEN {
            return Err(LightClientError::format(format!("{} bytes, shorter than the fixed fields", bytes.len())));
        }
        if bytes[..4] != LIGHT_CLIENT_PROOF_MAGIC {
            return Err(LightClientError::format("magic is not N42L"));
        }
        let scheme = bytes[4];
        if scheme != LIGHT_CLIENT_SCHEME_V1 {
            return Err(LightClientError::format(format!("unknown scheme {scheme:#04x}")));
        }
        let chain_id = u64::from_le_bytes(bytes[5..13].try_into().unwrap_or_default());
        Ok(Self {
            scheme,
            chain_id,
            genesis_hash: B256::from_slice(&bytes[13..45]),
            changes_hash: B256::from_slice(&bytes[45..77]),
            body: bytes[FIXED_LEN..].to_vec(),
        })
    }

    /// §4, every step in order.
    pub fn verify(&self, pins: &LightClientPins) -> Result<Verified, LightClientError> {
        use LightClientErrorTag as Tag;
        // 1. The pins.
        if self.chain_id != pins.chain_id {
            return Err(LightClientError::format(format!("chain id {} is not the pinned {}", self.chain_id, pins.chain_id)));
        }
        if self.genesis_hash != pins.genesis_hash {
            return Err(LightClientError::format(format!("genesis {} is not the pinned one", self.genesis_hash)));
        }
        // 2. Rule A, before any pairing: H2-v4's Commit message signs zero
        // whatever hash it is given.
        if self.changes_hash != B256::ZERO {
            return Err(LightClientError::new(Tag::RuleA, "changes_hash is not zero"));
        }
        // 3. The strict decode.
        let decoded = self.decode_body(pins)?;
        let DecodedBody { qc, headers, signers, signature, entries } = decoded;
        // 4. The header chain, with the view bound.
        check_commit_qc_links(&qc, &headers, true).map_err(|e| LightClientError::new(Tag::Link, e.to_string()))?;
        // 5. The quorum.
        if signers.len() < pins.quorum() {
            return Err(LightClientError::new(
                Tag::Quorum,
                format!("{} signers, quorum is {}", signers.len(), pins.quorum()),
            ));
        }
        // 6, 7. The Commit-domain aggregate; a Vote-domain one is a
        // PrepareQC, never accepted in its place.
        let keys = pins
            .set
            .public_keys_for_signers(&signers)
            .map_err(|e| LightClientError::new(Tag::Bitmap, e.to_string()))?;
        let identity = pins.identity();
        let message = commit_signing_message(identity, qc.view, qc.block_hash, self.changes_hash);
        if AggregateSignature::verify_h2_v4_aggregate(&message, &signature, &keys).is_err() {
            let vote = vote_signing_message(identity, qc.view, qc.block_hash);
            if AggregateSignature::verify_h2_v4_aggregate(&vote, &signature, &keys).is_ok() {
                return Err(LightClientError::new(Tag::PrepareDomain, "the QC is signed in the Vote domain"));
            }
            return Err(LightClientError::new(Tag::BadSignature, "the aggregate does not verify"));
        }
        // 8. Every header is final. 9. The state.
        let state = state::verify_entries(&entries, &headers)?;
        Ok(Verified {
            qc_view: qc.view,
            final_headers: headers.iter().map(|(hash, header)| (*hash, header.number)).collect(),
            headers: headers.into_iter().map(|(_, header)| header).collect(),
            state,
        })
    }

    /// §4.3: the chain and the state entries, strictly.
    fn decode_body(&self, pins: &LightClientPins) -> Result<DecodedBody, LightClientError> {
        use LightClientErrorTag as Tag;
        let (response, mut rest) = CommitQcResponse::decode_prefix(&self.body, LIGHT_CLIENT_MAX_HEADERS)
            .map_err(LightClientError::format)?;
        if response.headers.is_empty() {
            return Err(LightClientError::format("no headers: a bare QC proves nothing about a target"));
        }
        let checked = decode_commit_qc_response(response).map_err(|e| match e {
            CommitQcChainError::Qc(H2WireError::InvalidBitmap) => LightClientError::new(Tag::Bitmap, e.to_string()),
            e => LightClientError::format(e.to_string()),
        })?;
        let qc = checked.qc;
        if qc.view == 0 || qc.view == u64::MAX {
            return Err(LightClientError::format(format!("QC view {}", qc.view)));
        }
        if qc.block_hash == B256::ZERO {
            return Err(LightClientError::format("QC names the zero block hash"));
        }
        let signers = signer_indices(&qc, pins.validator_count())?;
        let signature = decode_signature(&qc)?;
        for (i, (_, header)) in checked.headers.iter().enumerate() {
            if header.mobile_registry_root.is_none() {
                return Err(LightClientError::format(format!("header {i} is not a 24-element Profile-1 header")));
            }
        }
        let entries = state::decode_entries(&mut rest)?;
        if !rest.is_empty() {
            return Err(LightClientError::format(format!("{} trailing bytes", rest.len())));
        }
        Ok(DecodedBody { qc, headers: checked.headers, signers, signature, entries })
    }
}

struct DecodedBody {
    qc: H2QuorumCertificate,
    headers: Vec<(B256, N42Header)>,
    signers: Vec<u32>,
    signature: BlsSignature,
    entries: Vec<StateEntry>,
}

/// The canonical bitmap's signers: `count == n`, no padding bit, at least
/// one bit set. A bitmap with no signer is short of the quorum (§6:
/// `bitmap_all_zero` is a quorum refusal).
fn signer_indices(qc: &H2QuorumCertificate, n: usize) -> Result<Vec<u32>, LightClientError> {
    let signers = canonical_signer_indices(qc, n).ok_or_else(|| {
        LightClientError::new(LightClientErrorTag::Bitmap, format!("bitmap is not canonical for {n} validators"))
    })?;
    if signers.is_empty() {
        return Err(LightClientError::new(LightClientErrorTag::Quorum, "bitmap has no signer"));
    }
    Ok(signers)
}

/// A 96-byte compressed G2 point that decompresses, is not the identity and
/// lies in the subgroup.
fn decode_signature(qc: &H2QuorumCertificate) -> Result<BlsSignature, LightClientError> {
    let bytes: &[u8; 96] = qc
        .aggregate_signature
        .as_slice()
        .try_into()
        .map_err(|_| LightClientError::format(format!("signature of {} bytes", qc.aggregate_signature.len())))?;
    BlsSignature::from_bytes_validated(bytes)
        .map_err(|_| LightClientError::format("signature is not a valid G2 subgroup point"))
}

/// [`LightClientProofV1::decode`] then [`LightClientProofV1::verify`].
pub fn verify_light_client_proof_v1(bytes: &[u8], pins: &LightClientPins) -> Result<Verified, LightClientError> {
    LightClientProofV1::decode(bytes)?.verify(pins)
}
