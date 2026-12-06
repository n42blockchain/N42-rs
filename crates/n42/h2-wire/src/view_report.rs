// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The v1.4 signed view report (V14-1, `docs/V14_SPEC_DRAFT.md`, "Wire"):
//! the body of `/rpc/view_report/1/ssz_snappy`, its size caps, the
//! canonical-encoding check of its certificate (kinds 1-4) and the signed
//! preimage.
//!
//! ```text
//! request  : nonce (32)
//! response : version u8 = 1 ‖ member u32 ‖ v_m u64 ‖ cert_kind u8 ‖ changes_hash (32)
//!            ‖ cert_len u32 ‖ cert ‖ signature (96)          (integers LE)
//! preimage : base(7, v_m) ‖ "N42VIEWRPT" ‖ nonce ‖ keccak256(cert_kind ‖ changes_hash ‖ cert)
//! ```
//!
//! Kinds: 1 a Vote-domain QC (also the genesis QC), 2 a Commit-domain QC with
//! its changes_hash, 3 a TC (changes_hash for a Commit-domain HighQC), 4 a
//! join certificate (`jc_ssz`). Kinds 1 and 4 carry a zero changes_hash.
//!
//! This module is the wire only: whether a reply counts (membership,
//! signature, aggregates, bound) is the consensus layer's check, which holds
//! the validator set. The body is not SSZ despite the protocol suffix. Caps
//! at the codec's 4,096-validator bound: a QC is at most 662 bytes, a TC
//! 1,292, a JC 16,490 (f + 1 = 1,366 distinct views), a body 16,636.

use alloy_primitives::{keccak256, B256};
use n42_h2_primitives::consensus::JoinCertificate;

use crate::h2_v4::{view_report_signing_message, H2V4ChainIdentity};
use crate::h2_wire::{
    decode_h2_qc, decode_h2_tc, encode_h2_qc, encode_h2_tc, H2QuorumCertificate, H2TimeoutCertificate,
    H2WireError,
};
use crate::join_certificate::{decode_jc, encode_jc, jc_fault_tolerance, JcDecodeError};

/// The only body version.
pub const VIEW_REPORT_VERSION: u8 = 1;
/// A request is exactly the nonce.
pub const VIEW_REPORT_REQUEST_LEN: usize = 32;
/// The body without its certificate: version, member, v_m, kind,
/// changes_hash, cert_len, signature.
pub const VIEW_REPORT_FIXED: usize = 1 + 4 + 8 + 1 + 32 + 4 + 96;
/// The codec's validator-set bound.
pub const VIEW_REPORT_MAX_VALIDATORS: usize = 4096;
/// The largest QC at 4,096 validators (`qc_ssz`).
pub const VIEW_REPORT_MAX_QC: usize = 8 + (4 + 32) + (4 + 96) + (4 + 2 + VIEW_REPORT_MAX_VALIDATORS / 8);
/// The largest TC at 4,096 validators (`tc_ssz`).
pub const VIEW_REPORT_MAX_TC: usize =
    8 + (4 + 96) + (4 + 2 + VIEW_REPORT_MAX_VALIDATORS / 8) + (4 + VIEW_REPORT_MAX_QC);
/// The largest JC at 4,096 validators: f + 1 = 1,366 entries, each in a
/// group of its own (`2 + 10·g + 2·(f+1) + 96`).
pub const VIEW_REPORT_MAX_JC: usize = {
    let entries = jc_fault_tolerance(VIEW_REPORT_MAX_VALIDATORS) + 1;
    2 + 10 * entries + 2 * entries + 96
};
/// The largest response body: the JC's.
pub const VIEW_REPORT_MAX_BODY: usize = VIEW_REPORT_FIXED + VIEW_REPORT_MAX_JC;

const _: () = assert!(
    VIEW_REPORT_MAX_QC == 662
        && VIEW_REPORT_MAX_TC == 1292
        && VIEW_REPORT_MAX_JC == 16_490
        && VIEW_REPORT_MAX_BODY == 16_636
);

/// A QC in the Vote domain (also the genesis QC).
pub const CERT_KIND_VOTE_QC: u8 = 1;
/// A QC in the Commit domain, with its changes_hash.
pub const CERT_KIND_COMMIT_QC: u8 = 2;
/// A TC; changes_hash is the one of a Commit-domain HighQC.
pub const CERT_KIND_TC: u8 = 3;
/// A join certificate.
pub const CERT_KIND_JC: u8 = 4;

/// Why a view-report body or its certificate is refused at decode. Each
/// maps to the draft's check id ([`Self::check`]); `Display` is the
/// vectors' informative reason text.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ViewReportError {
    /// Larger than the cap (`over_cap`).
    #[error("body {len} bytes above the cap {cap}")]
    OverCap {
        /// The body's length.
        len: usize,
        /// The cap.
        cap: usize,
    },
    /// Shorter than its layout (`body_length`).
    #[error("truncated")]
    Truncated,
    /// Not version 1 (`version`).
    #[error("version {0}")]
    Version(u8),
    /// Bytes after the signature (`body_length`).
    #[error("trailing bytes")]
    TrailingBytes,
    /// A kind other than 1-4 (`unknown_kind`).
    #[error("cert_kind {0}")]
    UnknownKind(u8),
    /// Kind 1 or 4 with a non-zero changes_hash (`changes_hash`).
    #[error("changes_hash must be zero for kind {0}")]
    NonZeroChangesHash(u8),
    /// A QC or TC that does not decode strictly (`cert_encoding`).
    #[error("cert: {0}")]
    Cert(H2WireError),
    /// A QC or TC that decodes but does not re-encode to the same bytes
    /// (`cert_encoding`).
    #[error("non-canonical cert")]
    NonCanonical,
    /// A JC that is not canonical for the set (the `jc_*` decode ids).
    #[error("{0}")]
    Jc(JcDecodeError),
}

impl ViewReportError {
    /// The draft's check id.
    pub const fn check(&self) -> &'static str {
        match self {
            Self::OverCap { .. } => "over_cap",
            Self::Truncated | Self::TrailingBytes => "body_length",
            Self::Version(_) => "version",
            Self::UnknownKind(_) => "unknown_kind",
            Self::NonZeroChangesHash(_) => "changes_hash",
            Self::Cert(_) | Self::NonCanonical => "cert_encoding",
            Self::Jc(e) => e.check(),
        }
    }
}

/// The certificate a report carries, decoded and canonical; the variant is
/// the kind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ViewReportCert {
    /// Kind 1: a Vote-domain QC, or the genesis QC.
    VoteQc(H2QuorumCertificate),
    /// Kind 2: a Commit-domain QC (its changes_hash is the report's).
    CommitQc(H2QuorumCertificate),
    /// Kind 3: a TC.
    Tc(H2TimeoutCertificate),
    /// Kind 4: a join certificate.
    Jc(JoinCertificate),
}

impl ViewReportCert {
    /// The wire kind.
    pub const fn kind(&self) -> u8 {
        match self {
            Self::VoteQc(_) => CERT_KIND_VOTE_QC,
            Self::CommitQc(_) => CERT_KIND_COMMIT_QC,
            Self::Tc(_) => CERT_KIND_TC,
            Self::Jc(_) => CERT_KIND_JC,
        }
    }

    /// The certificate's view (a JC's is `min(view_i) - 1`): the W0
    /// candidate.
    pub fn view(&self) -> u64 {
        match self {
            Self::VoteQc(qc) | Self::CommitQc(qc) => qc.view,
            Self::Tc(tc) => tc.view,
            Self::Jc(jc) => jc.view(),
        }
    }

    /// The canonical bytes (`qc_ssz`, `tc_ssz` or `jc_ssz`).
    pub fn encode(&self) -> Result<Vec<u8>, ViewReportError> {
        match self {
            Self::VoteQc(qc) | Self::CommitQc(qc) => encode_h2_qc(qc).map_err(ViewReportError::Cert),
            Self::Tc(tc) => encode_h2_tc(tc).map_err(ViewReportError::Cert),
            Self::Jc(jc) => Ok(encode_jc(jc)),
        }
    }
}

/// A view-report response body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ViewReport {
    /// The responder's member index.
    pub member: u32,
    /// `min(current view, enter(cert))` at the responder.
    pub v_m: u64,
    /// [`CERT_KIND_VOTE_QC`], [`CERT_KIND_COMMIT_QC`], [`CERT_KIND_TC`] or
    /// [`CERT_KIND_JC`].
    pub cert_kind: u8,
    /// See the kinds.
    pub changes_hash: B256,
    /// The certificate's canonical bytes.
    pub cert: Vec<u8>,
    /// The member's BLS signature over [`Self::signing_message`].
    pub signature: [u8; 96],
}

impl ViewReport {
    /// An unsigned report over `cert` (signature zero until it is set).
    /// `changes_hash` must be zero for kinds 1 and 4; it is the Commit
    /// domain's for kind 2 and the HighQC's for kind 3.
    pub fn unsigned(
        member: u32,
        v_m: u64,
        cert: &ViewReportCert,
        changes_hash: B256,
    ) -> Result<Self, ViewReportError> {
        let cert_kind = cert.kind();
        if matches!(cert_kind, CERT_KIND_VOTE_QC | CERT_KIND_JC) && changes_hash != B256::ZERO {
            return Err(ViewReportError::NonZeroChangesHash(cert_kind));
        }
        let report = Self { member, v_m, cert_kind, changes_hash, cert: cert.encode()?, signature: [0; 96] };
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
    /// [`Self::decode_cert`], after the signature check, which covers them.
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

    /// The certificate for a set of `n` members: a known kind, decoded
    /// strictly and canonical (a QC or TC re-encoded and byte-compared; a
    /// JC's decode is canonical by construction), kinds 1 and 4 with a zero
    /// changes_hash. Says nothing about its signatures.
    pub fn decode_cert(&self, n: usize) -> Result<ViewReportCert, ViewReportError> {
        decode_report_cert(self.cert_kind, self.changes_hash, &self.cert, Some(n))
    }
}

/// The certificate of `cert_kind` in `cert`: a known kind, decoded strictly
/// and canonical (a QC or TC re-encoded and byte-compared; a JC's decode is
/// canonical by construction), kinds 1 and 4 with a zero changes_hash. Kind
/// 4 is known only with `jc_set`, the set size a JC decodes against; without
/// it (`/rpc/view_cert/1`, which carries kinds 1-3 only) it is an unknown
/// kind. Shared by the view-report and view-cert bodies, so both read the
/// certificate encodings one way. Says nothing about signatures.
pub(crate) fn decode_report_cert(
    cert_kind: u8,
    changes_hash: B256,
    cert: &[u8],
    jc_set: Option<usize>,
) -> Result<ViewReportCert, ViewReportError> {
    match cert_kind {
        CERT_KIND_VOTE_QC | CERT_KIND_COMMIT_QC => {
            let qc = decode_h2_qc(cert).map_err(ViewReportError::Cert)?;
            if encode_h2_qc(&qc).map_err(ViewReportError::Cert)? != cert {
                return Err(ViewReportError::NonCanonical);
            }
            if cert_kind == CERT_KIND_VOTE_QC {
                if changes_hash != B256::ZERO {
                    return Err(ViewReportError::NonZeroChangesHash(CERT_KIND_VOTE_QC));
                }
                Ok(ViewReportCert::VoteQc(qc))
            } else {
                Ok(ViewReportCert::CommitQc(qc))
            }
        }
        CERT_KIND_TC => {
            let tc = decode_h2_tc(cert).map_err(ViewReportError::Cert)?;
            if encode_h2_tc(&tc).map_err(ViewReportError::Cert)? != cert {
                return Err(ViewReportError::NonCanonical);
            }
            Ok(ViewReportCert::Tc(tc))
        }
        CERT_KIND_JC => {
            let Some(n) = jc_set else {
                return Err(ViewReportError::UnknownKind(CERT_KIND_JC));
            };
            if changes_hash != B256::ZERO {
                return Err(ViewReportError::NonZeroChangesHash(CERT_KIND_JC));
            }
            decode_jc(cert, n).map(ViewReportCert::Jc).map_err(ViewReportError::Jc)
        }
        other => Err(ViewReportError::UnknownKind(other)),
    }
}

/// A request body: exactly the nonce.
pub fn decode_view_report_request(body: &[u8]) -> Result<B256, ViewReportError> {
    match body.len() {
        VIEW_REPORT_REQUEST_LEN => Ok(B256::from_slice(body)),
        len if len > VIEW_REPORT_REQUEST_LEN => Err(ViewReportError::OverCap { len, cap: VIEW_REPORT_REQUEST_LEN }),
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

    /// Every entry of both V14-1 tables (tenure 1 and tenure 8) that carries
    /// a response body.
    fn entries(v: &Value) -> Vec<(String, Value, B256)> {
        let mut out = Vec::new();
        for table in ["item1_view_report", "item1_view_report_tenure8"] {
            let item = &v[table];
            let nonce = B256::from_slice(&hex_bytes(&item["nonce"]));
            for (name, entry) in item.as_object().expect("object") {
                if entry.get("response_body").is_some() {
                    out.push((format!("{table}.{name}"), entry.clone(), nonce));
                }
            }
        }
        out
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
        let mut seen = 0;
        let mut kinds = std::collections::BTreeSet::new();
        for (name, entry, nonce) in entries(&v) {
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
            kinds.insert(report.cert_kind);
        }
        assert!(seen >= 14, "{seen} signed entries");
        assert_eq!(kinds.into_iter().collect::<Vec<_>>(), vec![1, 2, 3, 4, 5], "every kind is covered, and kind 5");
    }

    /// The refusals this module decides (body and certificate shape) carry
    /// the vector's check id; the accepts decode to their certificate view
    /// and re-encode through [`ViewReport::unsigned`] byte for byte.
    #[test]
    fn decode_refusals_and_accepts_match_the_vectors() {
        let v = vectors();
        let n = v["pubkeys"].as_array().expect("keys").len();
        let (mut accepts, mut decided) = (0, 0);
        for (name, entry, _) in entries(&v) {
            let result = &entry["result"];
            let body = hex_bytes(&entry["response_body"]);
            let decoded = ViewReport::decode(&body).and_then(|report| report.decode_cert(n).map(|cert| (report, cert)));
            if result["accept"].as_bool() == Some(true) {
                accepts += 1;
                let (report, cert) = decoded.unwrap_or_else(|e| panic!("{name}: {e}"));
                assert_eq!(cert.view(), result["cert_view"].as_u64().expect("view"), "{name}");
                assert_eq!(cert.kind(), report.cert_kind, "{name}");
                let mut rebuilt =
                    ViewReport::unsigned(report.member, report.v_m, &cert, report.changes_hash).expect(&name);
                rebuilt.signature = report.signature;
                assert_eq!(rebuilt.encode(), body, "{name}: rebuilt");
                continue;
            }
            let ids: Vec<String> = match &result["check"] {
                Value::String(id) => vec![id.clone()],
                Value::Array(ids) => ids.iter().map(|id| id.as_str().expect("id").to_owned()).collect(),
                _ => continue,
            };
            if let Err(err) = decoded {
                decided += 1;
                assert!(ids.iter().any(|id| id == err.check()), "{name}: {} not in {ids:?}", err.check());
            }
        }
        assert!(accepts >= 10, "{accepts} accepts");
        assert!(decided >= 10, "{decided} refusals decided at decode");
    }

    /// Kind 4 on its own: a JC report round-trips, refuses a changes_hash,
    /// and decodes against the set size (f + 1 entries).
    #[test]
    fn kind_four_round_trips_and_refuses_a_changes_hash() {
        let sig = n42_h2_primitives::BlsSecretKey::key_gen(&[5u8; 32]).expect("key").sign_h2_v4(b"t");
        let jc = JoinCertificate::new(vec![(1, 41), (3, 43)], sig);
        let cert = ViewReportCert::Jc(jc.clone());
        let report = ViewReport::unsigned(2, 41, &cert, B256::ZERO).expect("report");
        assert_eq!(report.cert_kind, CERT_KIND_JC);
        assert_eq!(report.cert.len(), 122, "a two-view JC at n = 4");
        let decoded = ViewReport::decode(&report.encode()).expect("decode");
        assert_eq!(decoded.decode_cert(4), Ok(ViewReportCert::Jc(jc)));
        assert_eq!(cert.view(), 40);
        assert_eq!(
            decoded.decode_cert(7).map_err(|e| e.check()),
            Err("jc_count"),
            "f + 1 = 3 at n = 7"
        );
        assert_eq!(
            ViewReport::unsigned(2, 41, &cert, B256::repeat_byte(1)),
            Err(ViewReportError::NonZeroChangesHash(CERT_KIND_JC))
        );
        let mut tagged = decoded;
        tagged.changes_hash = B256::repeat_byte(1);
        assert_eq!(tagged.decode_cert(4).map_err(|e| e.check()), Err("changes_hash"));
    }

    /// The largest JC at the cap is a legal body; one byte more is not.
    #[test]
    fn the_largest_jc_body_is_exactly_at_the_cap() {
        let sig = n42_h2_primitives::BlsSecretKey::key_gen(&[6u8; 32]).expect("key").sign_h2_v4(b"t");
        let entries = jc_fault_tolerance(VIEW_REPORT_MAX_VALIDATORS) + 1;
        let jc = JoinCertificate::new((0..entries as u32).map(|i| (i, 1 + u64::from(i))).collect(), sig);
        let report = ViewReport::unsigned(0, 1, &ViewReportCert::Jc(jc), B256::ZERO).expect("at the cap");
        let body = report.encode();
        assert_eq!(body.len(), VIEW_REPORT_MAX_BODY);
        assert!(ViewReport::decode(&body).expect("decode").decode_cert(VIEW_REPORT_MAX_VALIDATORS).is_ok());
        let mut over = body;
        over.push(0);
        assert_eq!(ViewReport::decode(&over).map_err(|e| e.check()), Err("over_cap"));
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
        assert!(ViewReport::unsigned(0, 0, &ViewReportCert::VoteQc(genesis), B256::ZERO).is_err());
    }

    #[test]
    fn a_tc_may_carry_a_changes_hash_and_a_vote_qc_may_not() {
        let v = vectors();
        let body = hex_bytes(&v["item1_view_report"]["accept_tc"]["response_body"]);
        let cert = ViewReport::decode(&body).expect("decode").decode_cert(4).expect("cert");
        assert!(ViewReport::unsigned(0, 1, &cert, B256::repeat_byte(1)).is_ok());
        let body = hex_bytes(&v["item1_view_report"]["accept_qc"]["response_body"]);
        let cert = ViewReport::decode(&body).expect("decode").decode_cert(4).expect("cert");
        assert_eq!(
            ViewReport::unsigned(0, 1, &cert, B256::repeat_byte(1)),
            Err(ViewReportError::NonZeroChangesHash(CERT_KIND_VOTE_QC))
        );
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
        let mut padding = good;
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
