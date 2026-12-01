// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The v1.4 signed view report (V14-1, `docs/V14_SPEC_DRAFT.md`): the body of
//! `/rpc/view_report/1/ssz_snappy`, its size caps, canonical-encoding check
//! and signed preimage.
//!
//! A journal-less Profile-1 validator asks every member for a report over a
//! fresh nonce; each counted reply is `m`'s signature over the nonce and its
//! highest verified certificate, so a relay can neither replay an old report
//! nor swap in a lower certificate. This module is the wire only: whether a
//! reply counts (membership, signature, certificate, bound) is decided by the
//! consensus layer, which holds the validator set.
//!
//! ```text
//! request  : nonce (32)
//! response : version u8 = 1 ‖ member u32 ‖ v_m u64 ‖ cert_kind u8 ‖ changes_hash (32)
//!            ‖ cert_len u32 ‖ cert ‖ signature (96)          (integers LE)
//! preimage : base(7, v_m) ‖ "N42VIEWRPT" ‖ nonce ‖ keccak256(cert_kind ‖ changes_hash ‖ cert)
//! ```
//!
//! The body is not SSZ despite the protocol suffix. Caps are computed at the
//! H2 codec's 4,096-validator bound: a QC is at most 662 bytes, a TC 1,292,
//! a body 1,438.

use alloy_primitives::{keccak256, B256};

use crate::h2_v4::{view_report_signing_message, H2V4ChainIdentity};
use crate::h2_wire::{
    decode_h2_qc, decode_h2_tc, encode_h2_qc, encode_h2_tc, H2QuorumCertificate, H2TimeoutCertificate,
    H2WireError,
};

/// The only body version.
pub const VIEW_REPORT_VERSION: u8 = 1;
/// A request is exactly the nonce.
pub const VIEW_REPORT_REQUEST_LEN: usize = 32;
/// The body without its certificate: version, member, v_m, kind,
/// changes_hash, cert_len, signature.
pub const VIEW_REPORT_FIXED: usize = 1 + 4 + 8 + 1 + 32 + 4 + 96;
/// The largest QC at 4,096 validators (`qc_ssz`).
pub const VIEW_REPORT_MAX_QC: usize = 8 + (4 + 32) + (4 + 96) + (4 + 2 + 4096 / 8);
/// The largest TC at 4,096 validators (`tc_ssz`).
pub const VIEW_REPORT_MAX_TC: usize = 8 + (4 + 96) + (4 + 2 + 4096 / 8) + (4 + VIEW_REPORT_MAX_QC);
/// The largest response body.
pub const VIEW_REPORT_MAX_BODY: usize = VIEW_REPORT_FIXED + VIEW_REPORT_MAX_TC;

const _: () = assert!(VIEW_REPORT_MAX_QC == 662 && VIEW_REPORT_MAX_TC == 1292 && VIEW_REPORT_MAX_BODY == 1438);

/// A QC in the Vote domain (also the genesis QC).
pub const CERT_KIND_VOTE_QC: u8 = 1;
/// A QC in the Commit domain, with its changes_hash.
pub const CERT_KIND_COMMIT_QC: u8 = 2;
/// A TC; changes_hash is the one of a Commit-domain HighQC.
pub const CERT_KIND_TC: u8 = 3;

/// Why a view-report body or its certificate is refused.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ViewReportError {
    /// Larger than [`VIEW_REPORT_MAX_BODY`].
    #[error("body {len} bytes above the cap {cap}")]
    OverCap {
        /// The body's length.
        len: usize,
        /// The cap.
        cap: usize,
    },
    /// Shorter than its layout.
    #[error("truncated")]
    Truncated,
    /// Not version 1.
    #[error("version {0}")]
    Version(u8),
    /// Bytes after the signature.
    #[error("trailing bytes")]
    TrailingBytes,
    /// A kind other than 1, 2, 3.
    #[error("cert_kind {0}")]
    UnknownKind(u8),
    /// Kind 1 with a non-zero changes_hash.
    #[error("changes_hash must be zero for kind 1")]
    NonZeroChangesHash,
    /// The certificate does not decode.
    #[error("cert: {0}")]
    Cert(H2WireError),
    /// The certificate decodes but does not re-encode to the same bytes, or
    /// is longer than its kind's cap.
    #[error("non-canonical cert")]
    NonCanonical,
}

/// The certificate a report carries, decoded and canonical.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ViewReportCert {
    /// Kinds 1 and 2.
    Qc(H2QuorumCertificate),
    /// Kind 3.
    Tc(H2TimeoutCertificate),
}

impl ViewReportCert {
    /// The certificate's view: what the requester takes for W0.
    pub const fn view(&self) -> u64 {
        match self {
            Self::Qc(qc) => qc.view,
            Self::Tc(tc) => tc.view,
        }
    }
}

/// A view-report response body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ViewReport {
    /// The responder's member index.
    pub member: u32,
    /// `min(current view, cert.view + 1)` at the responder.
    pub v_m: u64,
    /// [`CERT_KIND_VOTE_QC`], [`CERT_KIND_COMMIT_QC`] or [`CERT_KIND_TC`].
    pub cert_kind: u8,
    /// See the kinds.
    pub changes_hash: B256,
    /// `qc_ssz` or `tc_ssz`, canonical.
    pub cert: Vec<u8>,
    /// The member's BLS signature over [`Self::signing_message`].
    pub signature: [u8; 96],
}

impl ViewReport {
    /// An unsigned report over `cert` (signature zero until
    /// [`Self::signature`] is set). `changes_hash` must be zero for a
    /// Vote-domain QC; it is the Commit domain's for kinds 2 and 3.
    pub fn unsigned(
        member: u32,
        v_m: u64,
        cert: &ViewReportCert,
        commit_domain: bool,
        changes_hash: B256,
    ) -> Result<Self, ViewReportError> {
        let (cert_kind, bytes) = match cert {
            ViewReportCert::Qc(qc) => (
                if commit_domain { CERT_KIND_COMMIT_QC } else { CERT_KIND_VOTE_QC },
                encode_h2_qc(qc).map_err(ViewReportError::Cert)?,
            ),
            ViewReportCert::Tc(tc) => (CERT_KIND_TC, encode_h2_tc(tc).map_err(ViewReportError::Cert)?),
        };
        if cert_kind == CERT_KIND_VOTE_QC && changes_hash != B256::ZERO {
            return Err(ViewReportError::NonZeroChangesHash);
        }
        let report = Self { member, v_m, cert_kind, changes_hash, cert: bytes, signature: [0; 96] };
        if report.encoded_len() > VIEW_REPORT_MAX_BODY {
            return Err(ViewReportError::OverCap { len: report.encoded_len(), cap: VIEW_REPORT_MAX_BODY });
        }
        Ok(report)
    }

    /// The body's length.
    pub const fn encoded_len(&self) -> usize {
        VIEW_REPORT_FIXED + self.cert.len()
    }

    /// The response body.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.encoded_len());
        out.push(VIEW_REPORT_VERSION);
        out.extend_from_slice(&self.member.to_le_bytes());
        out.extend_from_slice(&self.v_m.to_le_bytes());
        out.push(self.cert_kind);
        out.extend_from_slice(self.changes_hash.as_slice());
        out.extend_from_slice(&(self.cert.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.cert);
        out.extend_from_slice(&self.signature);
        out
    }

    /// Check 1: the body decodes under the cap and the layout, version 1, no
    /// trailing bytes. The kind and the certificate are read by
    /// [`Self::decode_cert`] (after the signature check, which covers them).
    pub fn decode(body: &[u8]) -> Result<Self, ViewReportError> {
        if body.len() > VIEW_REPORT_MAX_BODY {
            return Err(ViewReportError::OverCap { len: body.len(), cap: VIEW_REPORT_MAX_BODY });
        }
        if body.len() < VIEW_REPORT_FIXED {
            return Err(ViewReportError::Truncated);
        }
        if body[0] != VIEW_REPORT_VERSION {
            return Err(ViewReportError::Version(body[0]));
        }
        let le4 = |at: usize| -> [u8; 4] { [body[at], body[at + 1], body[at + 2], body[at + 3]] };
        let member = u32::from_le_bytes(le4(1));
        let mut v_m = [0u8; 8];
        v_m.copy_from_slice(&body[5..13]);
        let v_m = u64::from_le_bytes(v_m);
        let cert_kind = body[13];
        let changes_hash = B256::from_slice(&body[14..46]);
        let cert_len = u32::from_le_bytes(le4(46)) as usize;
        let end = 50usize.checked_add(cert_len).and_then(|at| at.checked_add(96)).ok_or(ViewReportError::Truncated)?;
        if end > body.len() {
            return Err(ViewReportError::Truncated);
        }
        if end < body.len() {
            return Err(ViewReportError::TrailingBytes);
        }
        let cert = body[50..50 + cert_len].to_vec();
        let mut signature = [0u8; 96];
        signature.copy_from_slice(&body[50 + cert_len..end]);
        Ok(Self { member, v_m, cert_kind, changes_hash, cert, signature })
    }

    /// `keccak256(cert_kind ‖ changes_hash ‖ cert)`.
    pub fn cert_digest(&self) -> B256 {
        let mut input = Vec::with_capacity(1 + 32 + self.cert.len());
        input.push(self.cert_kind);
        input.extend_from_slice(self.changes_hash.as_slice());
        input.extend_from_slice(&self.cert);
        keccak256(input)
    }

    /// The 130-byte preimage `m` signs, for `nonce`.
    pub fn signing_message(&self, identity: H2V4ChainIdentity, nonce: B256) -> [u8; 130] {
        view_report_signing_message(identity, self.v_m, nonce, self.cert_digest())
    }

    /// The certificate: a known kind (kind 1 with a zero changes_hash),
    /// decoded, within its kind's cap and canonical (re-encoded and
    /// byte-compared). Says nothing about its signatures.
    pub fn decode_cert(&self) -> Result<ViewReportCert, ViewReportError> {
        match self.cert_kind {
            CERT_KIND_VOTE_QC | CERT_KIND_COMMIT_QC => {
                if self.cert_kind == CERT_KIND_VOTE_QC && self.changes_hash != B256::ZERO {
                    return Err(ViewReportError::NonZeroChangesHash);
                }
                let qc = decode_h2_qc(&self.cert).map_err(ViewReportError::Cert)?;
                if self.cert.len() > VIEW_REPORT_MAX_QC || encode_h2_qc(&qc).map_err(ViewReportError::Cert)? != self.cert {
                    return Err(ViewReportError::NonCanonical);
                }
                Ok(ViewReportCert::Qc(qc))
            }
            CERT_KIND_TC => {
                let tc = decode_h2_tc(&self.cert).map_err(ViewReportError::Cert)?;
                if self.cert.len() > VIEW_REPORT_MAX_TC || encode_h2_tc(&tc).map_err(ViewReportError::Cert)? != self.cert {
                    return Err(ViewReportError::NonCanonical);
                }
                Ok(ViewReportCert::Tc(tc))
            }
            other => Err(ViewReportError::UnknownKind(other)),
        }
    }
}

/// A request body: exactly the nonce.
pub fn decode_view_report_request(body: &[u8]) -> Result<B256, ViewReportError> {
    match body.len() {
        VIEW_REPORT_REQUEST_LEN => Ok(B256::from_slice(body)),
        len if len > VIEW_REPORT_REQUEST_LEN => {
            Err(ViewReportError::OverCap { len, cap: VIEW_REPORT_REQUEST_LEN })
        }
        _ => Err(ViewReportError::Truncated),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    fn vectors() -> Value {
        serde_json::from_str(include_str!("../testdata/v14_draft_vectors.json")).expect("vectors")
    }

    fn hex_bytes(v: &Value) -> Vec<u8> {
        hex::decode(v.as_str().expect("hex").trim_start_matches("0x")).expect("hex")
    }

    fn identity(v: &Value) -> H2V4ChainIdentity {
        H2V4ChainIdentity {
            chain_id: v["chain_id"].as_u64().expect("chain id"),
            genesis_hash: B256::from_slice(&hex_bytes(&v["genesis_hash"])),
        }
    }

    #[test]
    fn caps_match_the_generator() {
        let caps = &vectors()["size_caps_4096_validators"];
        assert_eq!(caps["qc_bytes"].as_u64(), Some(VIEW_REPORT_MAX_QC as u64));
        assert_eq!(caps["tc_bytes"].as_u64(), Some(VIEW_REPORT_MAX_TC as u64));
        assert_eq!(caps["response_body_cap"].as_u64(), Some(VIEW_REPORT_MAX_BODY as u64));
        assert_eq!(caps["request_body"].as_u64(), Some(VIEW_REPORT_REQUEST_LEN as u64));
    }

    /// Every entry that carries its fields: the body decodes to them,
    /// re-encodes byte for byte, and the preimage is the vector's.
    #[test]
    fn signed_entries_round_trip_and_rebuild_their_preimage() {
        let v = vectors();
        let id = identity(&v);
        let item = &v["item1_view_report"];
        let nonce = B256::from_slice(&hex_bytes(&item["nonce"]));
        let mut seen = 0;
        for (name, entry) in item.as_object().expect("object") {
            if entry.get("preimage").is_none() {
                continue;
            }
            seen += 1;
            let body = hex_bytes(&entry["response_body"]);
            let report = ViewReport::decode(&body).unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!(report.encode(), body, "{name}: round trip");
            assert_eq!(report.member as u64, entry["member"].as_u64().expect("member"), "{name}");
            assert_eq!(report.v_m, entry["v_m"].as_u64().expect("v_m"), "{name}");
            assert_eq!(report.cert_kind as u64, entry["cert_kind"].as_u64().expect("kind"), "{name}");
            assert_eq!(report.cert, hex_bytes(&entry["cert"]), "{name}");
            assert_eq!(report.signature.to_vec(), hex_bytes(&entry["signature"]), "{name}");
            assert_eq!(report.signing_message(id, nonce).to_vec(), hex_bytes(&entry["preimage"]), "{name}: preimage");
        }
        assert_eq!(seen, 14);
    }

    /// The negative decodes refuse at decode, with the vector's reason.
    #[test]
    fn negative_decodes_refuse_with_the_vector_reason() {
        let v = vectors();
        let item = &v["item1_view_report"];
        for name in ["refuse_version_2", "refuse_truncated", "refuse_trailing_byte", "refuse_over_cap"] {
            let entry = &item[name];
            let reason = entry["result"]["reason"].as_str().expect("reason");
            let err = ViewReport::decode(&hex_bytes(&entry["response_body"])).expect_err(name);
            assert_eq!(err.to_string(), reason, "{name}");
        }
    }

    /// The certificate checks that need no key: the padding bit, the unknown
    /// kind and kind 1 with a changes_hash refuse with the vector's reason;
    /// every accepted entry's certificate is canonical.
    #[test]
    fn certificate_shape_checks() {
        let v = vectors();
        let item = &v["item1_view_report"];
        for name in ["refuse_bitmap_padding_bit", "refuse_unknown_kind", "refuse_kind1_nonzero_changes_hash"] {
            let entry = &item[name];
            let reason = entry["result"]["reason"].as_str().expect("reason");
            let report = ViewReport::decode(&hex_bytes(&entry["response_body"])).expect(name);
            assert_eq!(report.decode_cert().expect_err(name).to_string(), reason, "{name}");
        }
        for (name, entry) in item.as_object().expect("object") {
            if entry["result"]["accept"].as_bool() == Some(true) {
                let report = ViewReport::decode(&hex_bytes(&entry["response_body"])).expect(name);
                let cert = report.decode_cert().unwrap_or_else(|e| panic!("{name}: {e}"));
                assert_eq!(cert.view(), entry["result"]["cert_view"].as_u64().expect("view"), "{name}");
            }
        }
    }

    #[test]
    fn the_in_memory_genesis_bitmap_is_not_canonical() {
        let genesis = H2QuorumCertificate {
            view: 0,
            block_hash: B256::ZERO,
            aggregate_signature: Vec::new(),
            signers_bitmap: vec![0, 0],
        };
        // The codec refuses a zero count, so `[0, 0]` cannot be carried.
        assert!(ViewReport::unsigned(0, 0, &ViewReportCert::Qc(genesis), false, B256::ZERO).is_err());
    }

    #[test]
    fn unsigned_reports_rebuild_the_vector_bodies() {
        let v = vectors();
        let entry = &v["item1_view_report"]["accept_tc"];
        let body = hex_bytes(&entry["response_body"]);
        let decoded = ViewReport::decode(&body).expect("decode");
        let cert = decoded.decode_cert().expect("cert");
        let mut rebuilt = ViewReport::unsigned(decoded.member, decoded.v_m, &cert, false, B256::ZERO).expect("build");
        rebuilt.signature = decoded.signature;
        assert_eq!(rebuilt.encode(), body);
        assert!(ViewReport::unsigned(0, 1, &cert, false, B256::repeat_byte(1)).is_ok(), "a TC may carry a changes_hash");
    }

    /// v1.4 adoption rule: the QC and TC decoders are strict on their own,
    /// before any re-encode compare: a set padding bit in a bitmap (the
    /// certificate's or its HighQC's) and a trailing byte are refused.
    #[test]
    fn qc_and_tc_decoders_refuse_padding_bits_and_trailing_bytes() {
        let qc = H2QuorumCertificate {
            view: 40,
            block_hash: B256::repeat_byte(0x40),
            aggregate_signature: vec![0xaa; 96],
            signers_bitmap: vec![4, 0, 0x07],
        };
        let good = encode_h2_qc(&qc).expect("qc");
        assert_eq!(decode_h2_qc(&good).expect("canonical"), qc);
        let mut trailing = good.clone();
        trailing.push(0);
        assert_eq!(decode_h2_qc(&trailing), Err(H2WireError::TrailingBytes));
        let mut padding = good.clone();
        let last = padding.len() - 1;
        padding[last] |= 0x80;
        assert_eq!(decode_h2_qc(&padding), Err(H2WireError::InvalidBitmap));

        let tc = H2TimeoutCertificate {
            view: 41,
            aggregate_signature: vec![0xbb; 96],
            signers_bitmap: vec![4, 0, 0x0d],
            high_qc: qc,
        };
        let good = encode_h2_tc(&tc).expect("tc");
        assert_eq!(decode_h2_tc(&good).expect("canonical"), tc);
        let mut trailing = good.clone();
        trailing.push(0);
        assert_eq!(decode_h2_tc(&trailing), Err(H2WireError::TrailingBytes));
        // The TC's own bitmap: view 8, then u32 len + 96-byte aggregate, then
        // u32 len + 3-byte bitmap; its last byte is at 8 + 100 + 4 + 2.
        let mut padding = good.clone();
        padding[8 + 100 + 4 + 2] |= 0x80;
        assert_eq!(decode_h2_tc(&padding), Err(H2WireError::InvalidBitmap));
        // The HighQC's bitmap is the TC's last byte.
        let mut padding = good.clone();
        let last = padding.len() - 1;
        padding[last] |= 0x80;
        assert_eq!(decode_h2_tc(&padding), Err(H2WireError::InvalidBitmap));
        // A trailing byte inside the HighQC field (its length prefix grown by one).
        let mut inner = good[..8 + 100 + 7].to_vec();
        let high_qc = encode_h2_qc(&tc.high_qc).expect("qc");
        inner.extend_from_slice(&((high_qc.len() + 1) as u32).to_le_bytes());
        inner.extend_from_slice(&high_qc);
        inner.push(0);
        assert_eq!(decode_h2_tc(&inner), Err(H2WireError::TrailingBytes));
    }

    #[test]
    fn requests_are_exactly_the_nonce() {
        assert!(decode_view_report_request(&[7; 32]).is_ok());
        assert_eq!(decode_view_report_request(&[7; 31]), Err(ViewReportError::Truncated));
        assert!(matches!(decode_view_report_request(&[7; 33]), Err(ViewReportError::OverCap { .. })));
    }
}
