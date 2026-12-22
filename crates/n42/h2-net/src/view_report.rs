// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! `/rpc/view_report/1/ssz_snappy` (v1.4 V14-1, `docs/V14_SPEC_DRAFT.md`):
//! a journal-less Profile-1 validator asks every member for a signed report
//! of its highest certificate over a fresh nonce.
//!
//! Framing exactly as the status RPC: request `varint(len) ‖
//! snappy-framed(nonce)`, response `0x00 ‖ varint(len) ‖ snappy-framed(body)`,
//! one request and one response per stream. The declared length is capped
//! **before** anything is decompressed (32 for a request, 16,636 for a
//! response) and the decoded length must equal it. The body is
//! [`n42_h2_wire::view_report::ViewReport`]; whether it counts is the
//! consensus layer's check.
//!
//! The transport surfaces every request; whom to answer is the node's
//! (members only, one reply per member per second:
//! `n42_h2_consensus::protocol::view_report_limit::PerPeerReplyLimit`, and
//! no reply at all under the E < S silence). A dropped channel is a
//! no-reply, as is a peer that does not speak the protocol (a v1.3 binary).

use std::collections::HashMap;
use std::io;
use std::time::Duration;

use alloy_primitives::B256;
use futures::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use libp2p::request_response::{self, OutboundRequestId, ResponseChannel};
use libp2p::StreamProtocol;
use n42_h2_wire::view_report::{VIEW_REPORT_MAX_BODY, VIEW_REPORT_REQUEST_LEN};

use crate::status::{frame_payload, RESPONSE_CODE_SUCCESS};

/// The protocol id.
pub const VIEW_REPORT_PROTOCOL: &str = "/rpc/view_report/1/ssz_snappy";
/// How long a requester waits for one reply (default, unmeasured).
pub const VIEW_REPORT_REPLY_TIMEOUT: Duration = Duration::from_secs(5);

/// The protocol id, negotiated.
pub fn view_report_protocol() -> StreamProtocol {
    StreamProtocol::new(VIEW_REPORT_PROTOCOL)
}

/// Compressed bytes a frame of `decoded` bytes may take on the wire
/// (snappy's worst case plus the stream identifier and chunk headers).
const fn wire_cap(decoded: usize) -> usize {
    decoded + decoded / 6 + 64
}

/// Where the answer to a [`crate::TransportEvent::ViewReportRequest`] goes.
#[derive(Debug)]
pub struct ViewReportChannel(pub(crate) ResponseChannel<Vec<u8>>);

/// Codec of the view-report protocol.
#[derive(Debug, Clone, Default)]
pub struct ViewReportCodec;

impl request_response::Codec for ViewReportCodec {
    type Protocol = StreamProtocol;
    type Request = B256;
    type Response = Vec<u8>;

    async fn read_request<T>(&mut self, _: &Self::Protocol, io: &mut T) -> io::Result<Self::Request>
    where
        T: AsyncRead + Unpin + Send,
    {
        let body = crate::rpc::read_framed_limit(io, wire_cap(VIEW_REPORT_REQUEST_LEN), VIEW_REPORT_REQUEST_LEN as u64)
            .await?;
        n42_h2_wire::view_report::decode_view_report_request(&body)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))
    }

    async fn read_response<T>(&mut self, _: &Self::Protocol, io: &mut T) -> io::Result<Self::Response>
    where
        T: AsyncRead + Unpin + Send,
    {
        let mut code = [0u8; 1];
        io.read_exact(&mut code).await?;
        if code[0] != RESPONSE_CODE_SUCCESS {
            return Err(io::Error::other(format!("peer returned response code {}", code[0])));
        }
        crate::rpc::read_framed_limit(io, wire_cap(VIEW_REPORT_MAX_BODY), VIEW_REPORT_MAX_BODY as u64).await
    }

    async fn write_request<T>(&mut self, _: &Self::Protocol, io: &mut T, nonce: Self::Request) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        let framed = frame_payload(nonce.as_slice()).map_err(|e| io::Error::other(e.to_string()))?;
        io.write_all(&framed).await?;
        io.close().await
    }

    async fn write_response<T>(&mut self, _: &Self::Protocol, io: &mut T, body: Self::Response) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        let mut out = vec![RESPONSE_CODE_SUCCESS];
        out.extend_from_slice(&frame_payload(&body).map_err(|e| io::Error::other(e.to_string()))?);
        io.write_all(&out).await?;
        io.close().await
    }
}

/// The view-report behaviour.
pub type ViewReportBehaviour = request_response::Behaviour<ViewReportCodec>;

/// Builds the behaviour: served and asked, with the reply timeout.
pub fn view_report_behaviour() -> ViewReportBehaviour {
    request_response::Behaviour::with_codec(
        ViewReportCodec,
        [(view_report_protocol(), request_response::ProtocolSupport::Full)],
        request_response::Config::default().with_request_timeout(VIEW_REPORT_REPLY_TIMEOUT),
    )
}

/// What the transport keeps for the protocol: the nonces in flight.
#[derive(Debug, Default)]
pub(crate) struct ViewReportState {
    pub(crate) requests: HashMap<OutboundRequestId, B256>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use libp2p::request_response::Codec as _;

    fn vectors() -> serde_json::Value {
        serde_json::from_str(include_str!("../../h2-wire/testdata/v14_draft_vectors.json")).expect("vectors")
    }

    #[tokio::test]
    async fn request_and_response_round_trip() {
        let mut codec = ViewReportCodec;
        let nonce = B256::repeat_byte(0x42);
        let mut wire = Vec::new();
        codec.write_request(&view_report_protocol(), &mut wire, nonce).await.expect("write");
        assert_eq!(codec.read_request(&view_report_protocol(), &mut wire.as_slice()).await.expect("read"), nonce);

        let v = vectors();
        let body = hex::decode(
            v["item1_view_report"]["accept_tc"]["response_body"].as_str().expect("hex").trim_start_matches("0x"),
        )
        .expect("hex");
        let mut wire = Vec::new();
        codec.write_response(&view_report_protocol(), &mut wire, body.clone()).await.expect("write");
        assert_eq!(wire[0], RESPONSE_CODE_SUCCESS);
        assert_eq!(codec.read_response(&view_report_protocol(), &mut wire.as_slice()).await.expect("read"), body);
    }

    /// The varint is checked before anything is decompressed: a request
    /// declaring 33 bytes, or a response declaring 16,637, is refused on the
    /// declaration alone.
    #[tokio::test]
    async fn over_cap_declarations_are_refused_before_decompressing() {
        let mut codec = ViewReportCodec;
        let request = frame_payload(&[0u8; 33]).expect("frame");
        let err = codec.read_request(&view_report_protocol(), &mut request.as_slice()).await.expect_err("33");
        assert!(err.to_string().contains("too long") || err.to_string().contains("33"), "{err}");
        // Only the varint: nothing after it is needed to refuse.
        let declared = crate::status::encode_varint(VIEW_REPORT_MAX_BODY as u64 + 1);
        let mut response = vec![RESPONSE_CODE_SUCCESS];
        response.extend_from_slice(&declared);
        let err = codec.read_response(&view_report_protocol(), &mut response.as_slice()).await.expect_err("16637");
        assert_ne!(err.kind(), io::ErrorKind::UnexpectedEof, "refused on the declaration: {err}");
        let short = frame_payload(&[0u8; 31]).expect("frame");
        assert!(codec.read_request(&view_report_protocol(), &mut short.as_slice()).await.is_err());
    }

    #[tokio::test]
    async fn a_non_success_code_is_a_no_reply() {
        let mut codec = ViewReportCodec;
        let wire = [2u8, 0];
        assert!(codec.read_response(&view_report_protocol(), &mut wire.as_slice()).await.is_err());
    }

    /// The largest body, a JC report at the cap, goes through the framing.
    #[tokio::test]
    async fn a_body_at_the_cap_round_trips() {
        let mut codec = ViewReportCodec;
        let body = vec![0x5a; VIEW_REPORT_MAX_BODY];
        let mut wire = Vec::new();
        codec.write_response(&view_report_protocol(), &mut wire, body.clone()).await.expect("write");
        assert_eq!(codec.read_response(&view_report_protocol(), &mut wire.as_slice()).await.expect("read"), body);
        let over = vec![0x5a; VIEW_REPORT_MAX_BODY + 1];
        let mut wire = Vec::new();
        codec.write_response(&view_report_protocol(), &mut wire, over).await.expect("write");
        assert!(codec.read_response(&view_report_protocol(), &mut wire.as_slice()).await.is_err());
    }
}
