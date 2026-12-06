// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The `commit_qc/1` payload (sync standard §5.2) and its chain checks, with
//! no transport: what `h2-net`'s `commit_qc/1` client and an offline reader
//! (a snapshot bundle's `commit-qc.bin`, a light client proof) share.
//!
//! ```text
//! qc_len u32 ‖ QC wire ‖ header_count u16 ‖ header_count × (u32 len ‖ RLP header)
//! ```
//!
//! [`check_commit_qc_chain`] checks the payload's shape: the QC decodes, the
//! first header is the QC's block and its view is not above the QC's, each
//! next header is the parent of the one before. The QC's signature is the
//! caller's to verify.

use alloy_primitives::{keccak256, Bytes, B256};
use alloy_rlp::Decodable;
use n42_h2_wire::h2_wire::{decode_h2_qc, H2QuorumCertificate, H2WireError};

use crate::header_profile::{HeaderExtra, N42Header};

/// The largest QC wire form (§6.1).
pub const MAX_QC_BYTES: usize = 2048;
/// The most headers one wire reply carries.
pub const MAX_COMMIT_QC_HEADERS: usize = 256;
/// The largest RLP header a payload carries.
pub const MAX_HEADER_BYTES: u64 = 64 << 10;

/// The payload: the QC's wire form and the RLP headers from the QC's block
/// downwards.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CommitQcResponse {
    /// The QC, §1.2 wire form.
    pub qc: Vec<u8>,
    /// RLP headers, the QC's block first.
    pub headers: Vec<Bytes>,
}

impl CommitQcResponse {
    /// The payload bytes (gov5's `CommitQCResponse.Encode`).
    pub fn encode(&self) -> Result<Vec<u8>, String> {
        self.encode_capped(MAX_COMMIT_QC_HEADERS)
    }

    /// The payload bytes with at most `max_headers` headers (at most
    /// `u16::MAX`). Wire replies use [`Self::encode`]; a larger cap is for an
    /// offline file of this layout (a snapshot bundle's `commit-qc.bin`).
    pub fn encode_capped(&self, max_headers: usize) -> Result<Vec<u8>, String> {
        if self.qc.is_empty() || self.qc.len() > MAX_QC_BYTES {
            return Err(format!("syncwire: QC of {} bytes", self.qc.len()));
        }
        if self.headers.len() > max_headers.min(u16::MAX as usize) {
            return Err(format!("syncwire: {} headers", self.headers.len()));
        }
        let mut out = Vec::with_capacity(6 + self.qc.len() + self.headers.iter().map(|h| h.len() + 4).sum::<usize>());
        out.extend_from_slice(&(self.qc.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.qc);
        out.extend_from_slice(&(self.headers.len() as u16).to_le_bytes());
        for header in &self.headers {
            if header.is_empty() || header.len() as u64 > MAX_HEADER_BYTES {
                return Err(format!("syncwire: header of {} bytes", header.len()));
            }
            out.extend_from_slice(&(header.len() as u32).to_le_bytes());
            out.extend_from_slice(header);
        }
        Ok(out)
    }

    /// Decodes a payload, shape only (gov5's `DecodeCommitQCResponse`),
    /// with the wire bound of [`MAX_COMMIT_QC_HEADERS`] headers.
    pub fn decode(bytes: &[u8]) -> Result<Self, String> {
        Self::decode_capped(bytes, MAX_COMMIT_QC_HEADERS)
    }

    /// Decodes a payload of the same layout carrying at most `max_headers`
    /// headers. Wire replies use [`Self::decode`]; a larger cap is for an
    /// offline file of this layout.
    pub fn decode_capped(bytes: &[u8], max_headers: usize) -> Result<Self, String> {
        let (response, rest) = Self::decode_prefix(bytes, max_headers)?;
        if !rest.is_empty() {
            return Err(format!("syncwire: {} trailing bytes", rest.len()));
        }
        Ok(response)
    }

    /// Decodes a payload at the start of `bytes` and returns what follows it:
    /// the layout embedded in a larger container (a light client proof).
    pub fn decode_prefix(bytes: &[u8], max_headers: usize) -> Result<(Self, &[u8]), String> {
        let mut rest = bytes;
        let mut take = |n: usize| -> Result<&[u8], String> {
            if rest.len() < n {
                return Err("syncwire: short message".to_owned());
            }
            let (head, tail) = rest.split_at(n);
            rest = tail;
            Ok(head)
        };
        let qc_len = u32::from_le_bytes(take(4)?.try_into().unwrap_or_default()) as usize;
        if qc_len == 0 || qc_len > MAX_QC_BYTES {
            return Err(format!("syncwire: QC length {qc_len}"));
        }
        let qc = take(qc_len)?.to_vec();
        let count = u16::from_le_bytes(take(2)?.try_into().unwrap_or_default()) as usize;
        if count > max_headers {
            return Err(format!("syncwire: {count} headers > {max_headers}"));
        }
        let mut headers = Vec::with_capacity(count);
        for i in 0..count {
            let len = u32::from_le_bytes(take(4)?.try_into().unwrap_or_default()) as u64;
            if len == 0 || len > MAX_HEADER_BYTES {
                return Err(format!("syncwire: header {i} length {len}"));
            }
            headers.push(Bytes::copy_from_slice(take(len as usize)?));
        }
        Ok((Self { qc, headers }, rest))
    }
}

/// A payload whose shape checked: the QC decoded, the headers a descending
/// chain from the QC's block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckedCommitQc {
    /// The QC, decoded (its signature not yet verified).
    pub qc: H2QuorumCertificate,
    /// Its wire form.
    pub qc_wire: Vec<u8>,
    /// The headers with their hashes, the QC's block first. Empty when the
    /// QC's block is more than 256 headers above the request.
    pub headers: Vec<(B256, N42Header)>,
}

impl CheckedCommitQc {
    /// The block the headers reach down to, `(number, hash)`. `None` when
    /// the payload carries no headers.
    pub fn lowest(&self) -> Option<(u64, B256)> {
        self.headers.last().map(|(hash, header)| (header.number, *hash))
    }
}

/// Why a payload is refused.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum CommitQcChainError {
    /// The framing (lengths, counts, trailing bytes).
    #[error("{0}")]
    Shape(String),
    /// The QC's wire form does not decode.
    #[error("QC: {0}")]
    Qc(H2WireError),
    /// A header's RLP does not decode.
    #[error("header {index}: {reason}")]
    Header {
        /// Its position in the payload.
        index: usize,
        /// The decoder's reason.
        reason: String,
    },
    /// The first header is not the block the QC names.
    #[error("first header {hash} is not the QC's block {qc_block}")]
    FirstHeaderNotQcBlock {
        /// The first header's hash.
        hash: B256,
        /// The QC's block hash.
        qc_block: B256,
    },
    /// A header is not the parent of the one before it.
    #[error("header {0} does not link")]
    NoLink(usize),
    /// The first header's extra data carries no view (sync standard §5.2,
    /// light client proof v1 §4.4).
    #[error("first header carries no view: {0}")]
    NoHeaderView(String),
    /// The first header's view is above the QC's: no honest quorum certifies
    /// a header in a view before the one it was proposed in.
    #[error("first header's view {header_view} is above the QC's view {qc_view}")]
    HeaderViewAboveQc {
        /// The view in the first header's extra data.
        header_view: u64,
        /// The QC's view.
        qc_view: u64,
    },
}

/// Decodes a payload of at most `max_headers` headers: the framing, the QC
/// and every header's RLP. No chain check.
pub fn decode_commit_qc_payload(payload: &[u8], max_headers: usize) -> Result<CheckedCommitQc, CommitQcChainError> {
    decode_commit_qc_response(CommitQcResponse::decode_capped(payload, max_headers).map_err(CommitQcChainError::Shape)?)
}

/// Decodes the QC and every header of a payload already split into its
/// parts. No chain check.
pub fn decode_commit_qc_response(response: CommitQcResponse) -> Result<CheckedCommitQc, CommitQcChainError> {
    let qc = decode_h2_qc(&response.qc).map_err(CommitQcChainError::Qc)?;
    let mut headers = Vec::with_capacity(response.headers.len());
    for (index, raw) in response.headers.iter().enumerate() {
        let mut cursor = &raw[..];
        let header = N42Header::decode(&mut cursor)
            .map_err(|e| CommitQcChainError::Header { index, reason: e.to_string() })?;
        if !cursor.is_empty() {
            return Err(CommitQcChainError::Header { index, reason: "trailing bytes".to_owned() });
        }
        headers.push((keccak256(raw), header));
    }
    Ok(CheckedCommitQc { qc, qc_wire: response.qc, headers })
}

/// The chain checks of a decoded payload: the first header is the QC's
/// block, its view is at most the QC's view, and each later header is the
/// parent of the one before. No headers passes.
///
/// `require_view` refuses a first header whose extra data carries no view.
/// A light client proof requires one (§4.4). The sync client passes a header
/// without one: the QC's quorum signed its hash, and an honest quorum never
/// certifies a HotStuff block without `N42H` extra data, so the absence is
/// not a server's fault this check needs to catch.
///
/// The view bound is `<=`, not `==`: a leader re-proposes its locked block
/// unchanged in a later view (AM38 item 6), so the QC that commits it can
/// carry a view above the one in its header. A header's view above the QC's
/// is never certified by an honest quorum: a header is proposed in the view
/// it names and voted on in that view or, re-proposed, in a later one.
pub fn check_commit_qc_links(
    qc: &H2QuorumCertificate,
    headers: &[(B256, N42Header)],
    require_view: bool,
) -> Result<(), CommitQcChainError> {
    let Some((first_hash, first)) = headers.first() else {
        return Ok(());
    };
    if *first_hash != qc.block_hash {
        return Err(CommitQcChainError::FirstHeaderNotQcBlock { hash: *first_hash, qc_block: qc.block_hash });
    }
    match HeaderExtra::decode(&first.extra_data) {
        Ok(extra) if extra.view > qc.view => {
            return Err(CommitQcChainError::HeaderViewAboveQc { header_view: extra.view, qc_view: qc.view });
        }
        Ok(_) => {}
        Err(e) if require_view => return Err(CommitQcChainError::NoHeaderView(e.to_string())),
        Err(_) => {}
    }
    for (i, pair) in headers.windows(2).enumerate() {
        let (_, above) = &pair[0];
        let (hash, header) = &pair[1];
        if header.number.checked_add(1) != Some(above.number) || above.parent_hash != *hash {
            return Err(CommitQcChainError::NoLink(i + 1));
        }
    }
    Ok(())
}

/// [`decode_commit_qc_payload`] then [`check_commit_qc_links`], as the sync
/// client checks a reply (a first header without a view passes).
pub fn check_commit_qc_chain(payload: &[u8], max_headers: usize) -> Result<CheckedCommitQc, CommitQcChainError> {
    let checked = decode_commit_qc_payload(payload, max_headers)?;
    check_commit_qc_links(&checked.qc, &checked.headers, false)?;
    Ok(checked)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_consensus::Header;

    fn header(number: u64, parent: B256, view: u64) -> N42Header {
        N42Header::from(Header {
            number,
            parent_hash: parent,
            extra_data: HeaderExtra::with_committed_qc(view, Vec::new()).encode(),
            ..Default::default()
        })
    }

    fn qc(view: u64, block_hash: B256) -> H2QuorumCertificate {
        H2QuorumCertificate { view, block_hash, aggregate_signature: vec![0; 96], signers_bitmap: vec![4, 0, 0x07] }
    }

    fn hashed(h: N42Header) -> (B256, N42Header) {
        (h.hash_slow(), h)
    }

    #[test]
    fn the_first_headers_view_may_equal_or_trail_the_qcs_but_not_exceed_it() {
        let low = hashed(header(9, B256::repeat_byte(1), 40));
        let top = hashed(header(10, low.0, 41));
        let chain = [top.clone(), low];
        // Equal: the ordinary commit.
        assert_eq!(check_commit_qc_links(&qc(41, top.0), &chain, true), Ok(()));
        // Below: a re-proposal of the locked block in a later view (AM38 item 6).
        assert_eq!(check_commit_qc_links(&qc(45, top.0), &chain, true), Ok(()));
        // Above: refused.
        assert_eq!(
            check_commit_qc_links(&qc(40, top.0), &chain, true),
            Err(CommitQcChainError::HeaderViewAboveQc { header_view: 41, qc_view: 40 })
        );
        // No view at all.
        let bare = hashed(N42Header::from(Header { number: 10, parent_hash: chain[1].0, ..Default::default() }));
        assert!(matches!(
            check_commit_qc_links(&qc(41, bare.0), std::slice::from_ref(&bare), true),
            Err(CommitQcChainError::NoHeaderView(_))
        ));
        assert_eq!(check_commit_qc_links(&qc(41, bare.0), &[bare], false), Ok(()), "the sync client passes it");
    }

    #[test]
    fn links_are_number_and_parent_hash() {
        let low = hashed(header(9, B256::repeat_byte(1), 40));
        let top = hashed(header(10, low.0, 41));
        let gap = hashed(header(11, low.0, 41));
        assert_eq!(check_commit_qc_links(&qc(41, gap.0), &[gap, low.clone()], true), Err(CommitQcChainError::NoLink(1)));
        let stranger = hashed(header(10, B256::repeat_byte(2), 41));
        assert_eq!(check_commit_qc_links(&qc(41, stranger.0), &[stranger, low], true), Err(CommitQcChainError::NoLink(1)));
        assert!(matches!(
            check_commit_qc_links(&qc(41, B256::repeat_byte(3)), &[top], true),
            Err(CommitQcChainError::FirstHeaderNotQcBlock { .. })
        ));
        assert_eq!(check_commit_qc_links(&qc(41, B256::repeat_byte(3)), &[], true), Ok(()));
    }
}
