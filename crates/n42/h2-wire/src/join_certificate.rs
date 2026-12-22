// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! v1.4 V14-1 kind 4, the join certificate (`docs/V14_SPEC_DRAFT.md`, "Join
//! certificate", "Encoding `jc_ssz`"): one encoding, canonical.
//!
//! ```text
//! g u16 (>= 1) ‖ g × (view u64 ‖ count u16 (>= 1) ‖ count × signer u16) ‖ aggregate (96)
//! ```
//!
//! Integers little-endian. Groups by strictly ascending view, signers
//! strictly ascending within a group, no signer twice, exactly f + 1
//! entries, every signer `< n`, every view `>= 1`, nothing after the
//! aggregate. Each refusal carries the draft's check id
//! ([`JcDecodeError::check`]).

use n42_h2_primitives::consensus::JoinCertificate;
use n42_h2_primitives::BlsSignature;

/// The aggregate signature's length.
const AGGREGATE_LEN: usize = 96;

/// Why bytes are not a canonical JC for a set (the `jc_*` check ids, except
/// `jc_aggregate`, which is a verification and not a decode).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum JcDecodeError {
    /// The bytes end inside the layout (`jc_length`).
    #[error("JC: truncated")]
    Truncated,
    /// Bytes after the aggregate (`jc_length`).
    #[error("JC: trailing bytes")]
    TrailingBytes,
    /// g = 0 (`jc_no_group`).
    #[error("JC: no group")]
    NoGroup,
    /// A group with count 0 (`jc_empty_group`).
    #[error("JC: empty group")]
    EmptyGroup,
    /// Group views not strictly ascending (`jc_view_order`).
    #[error("JC: views not ascending")]
    ViewsNotAscending,
    /// Signers not strictly ascending within a group (`jc_signer_order`).
    #[error("JC: signers not ascending")]
    SignersNotAscending,
    /// A signer seen before (`jc_duplicate`).
    #[error("JC: duplicate signer")]
    DuplicateSigner,
    /// Not exactly f + 1 entries (`jc_count`).
    #[error("JC: {entries} entries, needs f+1 = {need}")]
    Count {
        /// Entries found.
        entries: usize,
        /// f + 1.
        need: usize,
    },
    /// A signer index `>= n` (`jc_non_member`).
    #[error("JC: signer not a member")]
    SignerNotAMember,
    /// A group at view 0 (`jc_view_zero`).
    #[error("JC: view 0")]
    ViewZero,
    /// The aggregate is not a signature encoding (`jc_aggregate`).
    #[error("JC: aggregate encoding")]
    AggregateEncoding,
}

impl JcDecodeError {
    /// The draft's check id.
    pub const fn check(&self) -> &'static str {
        match self {
            Self::Truncated | Self::TrailingBytes => "jc_length",
            Self::NoGroup => "jc_no_group",
            Self::EmptyGroup => "jc_empty_group",
            Self::ViewsNotAscending => "jc_view_order",
            Self::SignersNotAscending => "jc_signer_order",
            Self::DuplicateSigner => "jc_duplicate",
            Self::Count { .. } => "jc_count",
            Self::SignerNotAMember => "jc_non_member",
            Self::ViewZero => "jc_view_zero",
            Self::AggregateEncoding => "jc_aggregate",
        }
    }
}

/// f = ⌊(n − 1)/3⌋.
pub const fn jc_fault_tolerance(n: usize) -> usize {
    n.saturating_sub(1) / 3
}

/// The encoded length of a JC: `2 + 10·g + 2·entries + 96`.
pub fn jc_encoded_len(jc: &JoinCertificate) -> usize {
    let mut views: Vec<u64> = jc.entries.iter().map(|&(_, view)| view).collect();
    views.sort_unstable();
    views.dedup();
    2 + 10 * views.len() + 2 * jc.entries.len() + AGGREGATE_LEN
}

/// The canonical encoding: groups by ascending view, signers ascending in
/// each. Signer indices are u16 (the codec caps a set at 4,096).
pub fn encode_jc(jc: &JoinCertificate) -> Vec<u8> {
    let mut entries: Vec<(u64, u32)> = jc.entries.iter().map(|&(signer, view)| (view, signer)).collect();
    entries.sort_unstable();
    let mut out = Vec::with_capacity(jc_encoded_len(jc));
    let mut groups: Vec<(u64, Vec<u16>)> = Vec::new();
    for (view, signer) in entries {
        match groups.last_mut() {
            Some((last, signers)) if *last == view => signers.push(signer as u16),
            _ => groups.push((view, vec![signer as u16])),
        }
    }
    out.extend_from_slice(&(groups.len() as u16).to_le_bytes());
    for (view, signers) in &groups {
        out.extend_from_slice(&view.to_le_bytes());
        out.extend_from_slice(&(signers.len() as u16).to_le_bytes());
        for signer in signers {
            out.extend_from_slice(&signer.to_le_bytes());
        }
    }
    out.extend_from_slice(&jc.aggregate_signature.to_bytes());
    out
}

fn read<const N: usize>(data: &[u8], at: &mut usize) -> Result<[u8; N], JcDecodeError> {
    let bytes = data
        .get(*at..*at + N)
        .ok_or(JcDecodeError::Truncated)?
        .try_into()
        .map_err(|_| JcDecodeError::Truncated)?;
    *at += N;
    Ok(bytes)
}

/// Decodes a JC against a set of `n` members. The structure first (length,
/// groups, order, duplicates), then the count, membership and views; a
/// decoder that stops at the first failure gives one id of the set the
/// vectors list. The aggregate is checked for its encoding only; whether it
/// verifies is the caller's (`jc_aggregate`).
pub fn decode_jc(data: &[u8], n: usize) -> Result<JoinCertificate, JcDecodeError> {
    let mut at = 0;
    let groups = u16::from_le_bytes(read::<2>(data, &mut at)?);
    if groups == 0 {
        return Err(JcDecodeError::NoGroup);
    }
    let mut entries: Vec<(u32, u64)> = Vec::new();
    let mut last_view: Option<u64> = None;
    for _ in 0..groups {
        let view = u64::from_le_bytes(read::<8>(data, &mut at)?);
        if last_view.is_some_and(|last| view <= last) {
            return Err(JcDecodeError::ViewsNotAscending);
        }
        last_view = Some(view);
        let count = u16::from_le_bytes(read::<2>(data, &mut at)?);
        if count == 0 {
            return Err(JcDecodeError::EmptyGroup);
        }
        let mut last_signer: Option<u16> = None;
        for _ in 0..count {
            let signer = u16::from_le_bytes(read::<2>(data, &mut at)?);
            if entries.iter().any(|&(seen, _)| seen == u32::from(signer)) {
                return Err(JcDecodeError::DuplicateSigner);
            }
            if last_signer.is_some_and(|last| signer < last) {
                return Err(JcDecodeError::SignersNotAscending);
            }
            last_signer = Some(signer);
            entries.push((u32::from(signer), view));
        }
    }
    let aggregate = read::<AGGREGATE_LEN>(data, &mut at)?;
    if at != data.len() {
        return Err(JcDecodeError::TrailingBytes);
    }
    let need = jc_fault_tolerance(n) + 1;
    if entries.len() != need {
        return Err(JcDecodeError::Count { entries: entries.len(), need });
    }
    if entries.iter().any(|&(signer, _)| signer as usize >= n) {
        return Err(JcDecodeError::SignerNotAMember);
    }
    if entries.iter().any(|&(_, view)| view == 0) {
        return Err(JcDecodeError::ViewZero);
    }
    let aggregate_signature =
        BlsSignature::from_bytes(&aggregate).map_err(|_| JcDecodeError::AggregateEncoding)?;
    Ok(JoinCertificate::new(entries, aggregate_signature))
}

#[cfg(test)]
mod tests {
    use super::*;
    use n42_h2_primitives::BlsSecretKey;

    fn sig() -> BlsSignature {
        BlsSecretKey::key_gen(&[9u8; 32]).expect("key").sign_h2_v4(b"t")
    }

    #[test]
    fn round_trips_and_groups_canonically() {
        // Given out of order: the encoding groups by view, signers ascending.
        let jc = JoinCertificate::new(vec![(3, 41), (0, 40), (2, 41)], sig());
        let bytes = encode_jc(&jc);
        assert_eq!(bytes.len(), jc_encoded_len(&jc));
        assert_eq!(bytes.len(), 2 + 10 * 2 + 2 * 3 + 96);
        assert_eq!(&bytes[..2], &2u16.to_le_bytes());
        assert_eq!(&bytes[2..10], &40u64.to_le_bytes());
        let decoded = decode_jc(&bytes, 7).expect("f + 1 = 3 at n = 7");
        assert_eq!(decoded, jc);
        assert_eq!(decoded.view(), 39);
        assert_eq!(decode_jc(&bytes, 4), Err(JcDecodeError::Count { entries: 3, need: 2 }));
    }

    #[test]
    fn refusals_carry_their_check_ids() {
        let jc = JoinCertificate::new(vec![(0, 40), (1, 41)], sig());
        let good = encode_jc(&jc);
        let mut trailing = good.clone();
        trailing.push(0);
        assert_eq!(decode_jc(&trailing, 4).map_err(|e| e.check()), Err("jc_length"));
        assert_eq!(decode_jc(&good[..good.len() - 1], 4).map_err(|e| e.check()), Err("jc_length"));
        assert_eq!(decode_jc(&[0, 0], 4).map_err(|e| e.check()), Err("jc_no_group"));
        assert_eq!(decode_jc(&good, 1).map_err(|e| e.check()), Err("jc_count"));
        let member = encode_jc(&JoinCertificate::new(vec![(0, 40), (4, 40)], sig()));
        assert_eq!(decode_jc(&member, 4).map_err(|e| e.check()), Err("jc_non_member"));
        let zero = encode_jc(&JoinCertificate::new(vec![(0, 0), (1, 0)], sig()));
        assert_eq!(decode_jc(&zero, 4).map_err(|e| e.check()), Err("jc_view_zero"));
    }
}
