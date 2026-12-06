// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The view certificate by direct request/response (`docs/spec/VIEW_CERT_V1.md`,
//! the TC-gap rule): the bodies of `/rpc/view_cert/1/ssz_snappy`, their caps
//! and the certificate check.
//!
//! ```text
//! request  : view u64 LE                                   (8 bytes)
//! response : 0x00 ‖ cert_kind u8 ‖ changes_hash (32) ‖ cert_len u32 LE ‖ cert
//!            or 0x03 RESOURCE_UNAVAILABLE
//! ```
//!
//! The leading `0x00` / `0x03` is the status framing's response code; the
//! body this module encodes is what follows a `0x00`. `cert_kind` and `cert`
//! are the view-report encodings ([`crate::view_report`]), kinds 1-3 only:
//! 1 a Vote-domain QC, 2 a Commit-domain QC with its changes_hash, 3 a TC
//! with the changes_hash of a Commit-domain HighQC. Kind 4 (JC) is not used
//! and reads as an unknown kind. The body is not signed: the certificate
//! verifies on its own, which is the consensus layer's check.
//!
//! Caps: a request is exactly 8 bytes; a body at most 1 + 32 + 4 + 1,292 =
//! 1,329 bytes (the largest TC at the codec's 4,096 validators).

use alloy_primitives::B256;

use crate::view_report::{
    decode_report_cert, ViewReportCert, ViewReportError, CERT_KIND_JC, CERT_KIND_VOTE_QC, VIEW_REPORT_MAX_TC,
};

/// A request is exactly the view, u64 LE.
pub const VIEW_CERT_REQUEST_LEN: usize = 8;
/// The body without its certificate: kind, changes_hash, cert_len.
pub const VIEW_CERT_FIXED: usize = 1 + 32 + 4;
/// The largest body: the largest TC's.
pub const VIEW_CERT_MAX_BODY: usize = VIEW_CERT_FIXED + VIEW_REPORT_MAX_TC;

const _: () = assert!(VIEW_CERT_MAX_BODY == 1329);

/// The request body for `view`.
pub const fn encode_view_cert_request(view: u64) -> [u8; VIEW_CERT_REQUEST_LEN] {
    view.to_le_bytes()
}

/// A request body: exactly 8 bytes, the view.
pub fn decode_view_cert_request(body: &[u8]) -> Result<u64, ViewReportError> {
    match <[u8; VIEW_CERT_REQUEST_LEN]>::try_from(body) {
        Ok(view) => Ok(u64::from_le_bytes(view)),
        Err(_) if body.len() > VIEW_CERT_REQUEST_LEN => {
            Err(ViewReportError::OverCap { len: body.len(), cap: VIEW_CERT_REQUEST_LEN })
        }
        Err(_) => Err(ViewReportError::Truncated),
    }
}

/// A view-cert response body (after the `0x00` code).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ViewCertReply {
    /// 1, 2 or 3 (see the module).
    pub cert_kind: u8,
    /// Zero for kind 1; the Commit domain's for kind 2; the HighQC's for
    /// kind 3 (zero for a Vote-domain or genesis HighQC).
    pub changes_hash: B256,
    /// The certificate's canonical bytes (`qc_ssz` or `tc_ssz`).
    pub cert: Vec<u8>,
}

impl ViewCertReply {
    /// The reply carrying `cert`. Refuses a JC (kind 4 is not used), a
    /// non-zero changes_hash with kind 1, and a body above the cap.
    pub fn new(cert: &ViewReportCert, changes_hash: B256) -> Result<Self, ViewReportError> {
        let cert_kind = cert.kind();
        if cert_kind == CERT_KIND_JC {
            return Err(ViewReportError::UnknownKind(CERT_KIND_JC));
        }
        if cert_kind == CERT_KIND_VOTE_QC && changes_hash != B256::ZERO {
            return Err(ViewReportError::NonZeroChangesHash(cert_kind));
        }
        let reply = Self { cert_kind, changes_hash, cert: cert.encode()? };
        if reply.encoded_len() > VIEW_CERT_MAX_BODY {
            return Err(ViewReportError::OverCap { len: reply.encoded_len(), cap: VIEW_CERT_MAX_BODY });
        }
        Ok(reply)
    }

    /// The body's length.
    pub const fn encoded_len(&self) -> usize {
        VIEW_CERT_FIXED + self.cert.len()
    }

    /// The response body.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.encoded_len());
        out.push(self.cert_kind);
        out.extend_from_slice(self.changes_hash.as_slice());
        out.extend_from_slice(&(self.cert.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.cert);
        out
    }

    /// The body under the cap and the layout, no trailing bytes. The kind
    /// and the certificate are read by [`Self::decode_cert`].
    pub fn decode(body: &[u8]) -> Result<Self, ViewReportError> {
        if body.len() > VIEW_CERT_MAX_BODY {
            return Err(ViewReportError::OverCap { len: body.len(), cap: VIEW_CERT_MAX_BODY });
        }
        if body.len() < VIEW_CERT_FIXED {
            return Err(ViewReportError::Truncated);
        }
        let cert_kind = body[0];
        let changes_hash = B256::from_slice(&body[1..33]);
        let cert_len = u32::from_le_bytes([body[33], body[34], body[35], body[36]]) as usize;
        let end = VIEW_CERT_FIXED.checked_add(cert_len).ok_or(ViewReportError::Truncated)?;
        if end > body.len() {
            return Err(ViewReportError::Truncated);
        }
        if end < body.len() {
            return Err(ViewReportError::TrailingBytes);
        }
        Ok(Self { cert_kind, changes_hash, cert: body[VIEW_CERT_FIXED..].to_vec() })
    }

    /// The certificate: kind 1-3, decoded strictly and canonical, kind 1
    /// with a zero changes_hash (the view-report rules, kind 4 refused).
    /// Says nothing about its signatures.
    pub fn decode_cert(&self) -> Result<ViewReportCert, ViewReportError> {
        decode_report_cert(self.cert_kind, self.changes_hash, &self.cert, None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::h2_wire::{encode_h2_qc, H2QuorumCertificate, H2TimeoutCertificate};
    use crate::view_report::{CERT_KIND_COMMIT_QC, CERT_KIND_TC, VIEW_REPORT_MAX_QC, VIEW_REPORT_MAX_VALIDATORS};
    use n42_h2_primitives::consensus::JoinCertificate;
    use serde_json::Value;

    fn vectors() -> Value {
        serde_json::from_str(include_str!("../testdata/view_cert_vectors.json")).expect("vectors")
    }

    fn hex_bytes(v: &Value) -> Vec<u8> {
        hex::decode(v.as_str().expect("hex").trim_start_matches("0x")).expect("hex")
    }

    fn qc(view: u64) -> H2QuorumCertificate {
        H2QuorumCertificate {
            view,
            block_hash: B256::repeat_byte(view as u8),
            aggregate_signature: vec![0xaa; 96],
            signers_bitmap: vec![4, 0, 0x07],
        }
    }

    #[test]
    fn caps_match_the_rule_and_the_vectors() {
        assert_eq!(VIEW_CERT_MAX_BODY, 1 + 32 + 4 + 1292);
        let caps = &vectors()["caps"];
        assert_eq!(caps["request_body"].as_u64(), Some(VIEW_CERT_REQUEST_LEN as u64));
        assert_eq!(caps["response_body"].as_u64(), Some(VIEW_CERT_MAX_BODY as u64));
        assert_eq!(caps["tc_bytes_4096"].as_u64(), Some(VIEW_REPORT_MAX_TC as u64));
    }

    #[test]
    fn requests_are_exactly_the_view() {
        assert_eq!(decode_view_cert_request(&encode_view_cert_request(0x0102_0304_0506_0708)), Ok(0x0102_0304_0506_0708));
        assert_eq!(encode_view_cert_request(200), [200, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(decode_view_cert_request(&[1; 7]), Err(ViewReportError::Truncated));
        assert_eq!(decode_view_cert_request(&[1; 9]), Err(ViewReportError::OverCap { len: 9, cap: 8 }));
        assert_eq!(decode_view_cert_request(&[]), Err(ViewReportError::Truncated));
    }

    #[test]
    fn each_kind_round_trips() {
        let vote = ViewReportCert::VoteQc(qc(40));
        let commit = ViewReportCert::CommitQc(qc(41));
        let tc = ViewReportCert::Tc(H2TimeoutCertificate {
            view: 42,
            aggregate_signature: vec![0xbb; 96],
            signers_bitmap: vec![4, 0, 0x0d],
            high_qc: qc(41),
        });
        for (cert, hash) in [(vote, B256::ZERO), (commit, B256::repeat_byte(9)), (tc, B256::repeat_byte(9))] {
            let reply = ViewCertReply::new(&cert, hash).expect("reply");
            let body = reply.encode();
            assert_eq!(body.len(), reply.encoded_len());
            let back = ViewCertReply::decode(&body).expect("decode");
            assert_eq!(back, reply);
            assert_eq!(back.decode_cert().expect("cert"), cert);
        }
        assert_eq!(ViewCertReply::new(&ViewReportCert::VoteQc(qc(40)), B256::ZERO).map(|r| r.cert_kind), Ok(1));
        assert_eq!(ViewCertReply::new(&ViewReportCert::CommitQc(qc(40)), B256::ZERO).map(|r| r.cert_kind), Ok(CERT_KIND_COMMIT_QC));
    }

    #[test]
    fn kind_four_and_a_kind_one_changes_hash_are_refused() {
        let sig = n42_h2_primitives::BlsSecretKey::key_gen(&[5u8; 32]).expect("key").sign_h2_v4(b"t");
        let jc = ViewReportCert::Jc(JoinCertificate::new(vec![(1, 41), (3, 43)], sig));
        assert_eq!(ViewCertReply::new(&jc, B256::ZERO), Err(ViewReportError::UnknownKind(4)));
        let mut forced = ViewCertReply::new(&ViewReportCert::VoteQc(qc(40)), B256::ZERO).expect("reply");
        forced.cert_kind = 4;
        forced.cert = jc.encode().expect("jc");
        let decoded = ViewCertReply::decode(&forced.encode()).expect("layout");
        assert_eq!(decoded.decode_cert().map_err(|e| e.check()), Err("unknown_kind"));
        assert_eq!(
            ViewCertReply::new(&ViewReportCert::VoteQc(qc(40)), B256::repeat_byte(1)),
            Err(ViewReportError::NonZeroChangesHash(1))
        );
    }

    /// The largest TC at 4,096 validators is a legal body exactly at the
    /// cap; one byte more is refused before anything is decoded.
    #[test]
    fn the_largest_tc_is_exactly_at_the_cap() {
        let mut bitmap = (VIEW_REPORT_MAX_VALIDATORS as u16).to_le_bytes().to_vec();
        bitmap.resize(2 + VIEW_REPORT_MAX_VALIDATORS / 8, 0xff);
        let high = H2QuorumCertificate {
            view: u64::MAX - 1,
            block_hash: B256::repeat_byte(0xff),
            aggregate_signature: vec![0xff; 96],
            signers_bitmap: bitmap.clone(),
        };
        assert_eq!(encode_h2_qc(&high).expect("qc").len(), VIEW_REPORT_MAX_QC);
        let tc = H2TimeoutCertificate {
            view: u64::MAX - 1,
            aggregate_signature: vec![0xff; 96],
            signers_bitmap: bitmap,
            high_qc: high,
        };
        let reply = ViewCertReply::new(&ViewReportCert::Tc(tc), B256::repeat_byte(3)).expect("at the cap");
        let body = reply.encode();
        assert_eq!(body.len(), VIEW_CERT_MAX_BODY);
        assert_eq!(ViewCertReply::decode(&body).expect("decode").cert_kind, CERT_KIND_TC);
        let mut over = body;
        over.push(0);
        assert_eq!(ViewCertReply::decode(&over).map_err(|e| e.check()), Err("over_cap"));
    }

    #[test]
    fn layout_refusals() {
        let body = ViewCertReply::new(&ViewReportCert::VoteQc(qc(40)), B256::ZERO).expect("reply").encode();
        assert_eq!(ViewCertReply::decode(&body[..36]), Err(ViewReportError::Truncated));
        assert_eq!(ViewCertReply::decode(&body[..body.len() - 1]), Err(ViewReportError::Truncated));
        let mut trailing = body.clone();
        trailing.push(0);
        assert_eq!(ViewCertReply::decode(&trailing), Err(ViewReportError::TrailingBytes));
        let mut unknown = body;
        unknown[0] = 5;
        assert_eq!(ViewCertReply::decode(&unknown).expect("layout").decode_cert().map_err(|e| e.check()), Err("unknown_kind"));
    }

    /// Every request vector decodes to its view or is refused with its
    /// check id; every response vector decodes to its fields and certificate
    /// view and re-encodes byte for byte, or is refused with its check id.
    #[test]
    fn the_vectors_decode_as_they_say() {
        let v = vectors();
        let (mut accepts, mut refusals) = (0, 0);
        for (name, entry) in v["requests"].as_object().expect("requests") {
            let Some(body) = entry.get("body") else { continue };
            let body = hex_bytes(body);
            match decode_view_cert_request(&body) {
                Ok(view) => {
                    assert_eq!(entry["result"]["accept"].as_bool(), Some(true), "{name}");
                    assert_eq!(Some(view), entry["view"].as_u64(), "{name}");
                    assert_eq!(encode_view_cert_request(view).to_vec(), body, "{name}");
                    accepts += 1;
                }
                Err(err) => {
                    assert_eq!(entry["result"]["check"].as_str(), Some(err.check()), "{name}");
                    refusals += 1;
                }
            }
        }
        for (name, entry) in v["responses"].as_object().expect("responses") {
            let Some(body) = entry.get("body") else { continue };
            let body = hex_bytes(body);
            let decoded = ViewCertReply::decode(&body).and_then(|r| r.decode_cert().map(|c| (r, c)));
            if entry["result"]["decode"].as_bool() == Some(true) {
                let (reply, cert) = decoded.unwrap_or_else(|e| panic!("{name}: {e}"));
                assert_eq!(u64::from(reply.cert_kind), entry["cert_kind"].as_u64().expect("kind"), "{name}");
                assert_eq!(reply.changes_hash.to_vec(), hex_bytes(&entry["changes_hash"]), "{name}");
                assert_eq!(reply.cert, hex_bytes(&entry["cert"]), "{name}");
                assert_eq!(cert.view(), entry["cert_view"].as_u64().expect("view"), "{name}");
                assert_eq!(ViewCertReply::new(&cert, reply.changes_hash).expect(name).encode(), body, "{name}: rebuilt");
                accepts += 1;
            } else {
                let err = decoded.expect_err(name);
                assert_eq!(entry["result"]["check"].as_str(), Some(err.check()), "{name}");
                refusals += 1;
            }
        }
        assert!(accepts >= 6, "{accepts} accepts");
        assert!(refusals >= 8, "{refusals} refusals");
    }
}
