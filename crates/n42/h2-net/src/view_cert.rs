// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! `/rpc/view_cert/1/ssz_snappy` (`docs/spec/VIEW_CERT_V1.md`, the TC-gap
//! rule): a validator still in view `v` asks peers for a certificate that
//! takes it out of `v`.
//!
//! Framing exactly as `/rpc/view_report/1` (the status framing): request
//! `varint(len) ‖ snappy-framed(view u64 LE)`, response `0x00 ‖ varint(len)
//! ‖ snappy-framed(body)` or `0x03` RESOURCE_UNAVAILABLE (written `03 00`:
//! the code and an empty error message), one request and one response per
//! stream. The declared length is capped **before** anything is
//! decompressed (8 for a request, 1,329 for a body) and the decoded length
//! must equal it. The body is [`n42_h2_wire::view_cert::ViewCertReply`];
//! whether its certificate counts is the consensus layer's check.
//!
//! The transport surfaces every request; whom to answer (any connected
//! peer, within a per-peer and a global reply limit) is the node's. A dropped channel is a
//! no-reply, as is a peer that does not speak the protocol (a v1.3 binary).

use std::collections::HashMap;
use std::io;
use std::time::Duration;

use futures::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use libp2p::request_response::{self, OutboundRequestId, ResponseChannel};
use libp2p::StreamProtocol;
use n42_h2_wire::view_cert::{
    decode_view_cert_request, encode_view_cert_request, VIEW_CERT_MAX_BODY, VIEW_CERT_REQUEST_LEN,
};

use crate::rpc::RESPONSE_CODE_RESOURCE_UNAVAILABLE;
use crate::status::{frame_payload, RESPONSE_CODE_SUCCESS};

/// The protocol id.
pub const VIEW_CERT_PROTOCOL: &str = "/rpc/view_cert/1/ssz_snappy";
/// How long a requester waits for one reply. Below the first scheduled
/// re-ask (2 s after the first), so asks to one member never overlap.
pub const VIEW_CERT_REPLY_TIMEOUT: Duration = Duration::from_secs(2);

/// The protocol id, negotiated.
pub fn view_cert_protocol() -> StreamProtocol {
    StreamProtocol::new(VIEW_CERT_PROTOCOL)
}

/// Compressed bytes a frame of `decoded` bytes may take on the wire.
const fn wire_cap(decoded: usize) -> usize {
    decoded + decoded / 6 + 64
}

/// A view-cert answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ViewCertResponse {
    /// A certificate body ([`n42_h2_wire::view_cert::ViewCertReply`]), unchecked.
    Cert(Vec<u8>),
    /// `0x03` RESOURCE_UNAVAILABLE: nothing that enters above the view.
    Unavailable,
}

/// Where the answer to a [`crate::TransportEvent::ViewCertRequest`] goes.
#[derive(Debug)]
pub struct ViewCertChannel(pub(crate) ResponseChannel<ViewCertResponse>);

/// Codec of the view-cert protocol.
#[derive(Debug, Clone, Default)]
pub struct ViewCertCodec;

impl request_response::Codec for ViewCertCodec {
    type Protocol = StreamProtocol;
    type Request = u64;
    type Response = ViewCertResponse;

    async fn read_request<T>(&mut self, _: &Self::Protocol, io: &mut T) -> io::Result<Self::Request>
    where
        T: AsyncRead + Unpin + Send,
    {
        let body =
            crate::rpc::read_framed_limit(io, wire_cap(VIEW_CERT_REQUEST_LEN), VIEW_CERT_REQUEST_LEN as u64).await?;
        decode_view_cert_request(&body).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))
    }

    async fn read_response<T>(&mut self, _: &Self::Protocol, io: &mut T) -> io::Result<Self::Response>
    where
        T: AsyncRead + Unpin + Send,
    {
        let mut code = [0u8; 1];
        io.read_exact(&mut code).await?;
        match code[0] {
            RESPONSE_CODE_SUCCESS => Ok(ViewCertResponse::Cert(
                crate::rpc::read_framed_limit(io, wire_cap(VIEW_CERT_MAX_BODY), VIEW_CERT_MAX_BODY as u64).await?,
            )),
            // Decided on the code: what follows (an optional message) is not read.
            RESPONSE_CODE_RESOURCE_UNAVAILABLE => Ok(ViewCertResponse::Unavailable),
            other => Err(io::Error::other(format!("peer returned response code {other}"))),
        }
    }

    async fn write_request<T>(&mut self, _: &Self::Protocol, io: &mut T, view: Self::Request) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        let framed =
            frame_payload(&encode_view_cert_request(view)).map_err(|e| io::Error::other(e.to_string()))?;
        io.write_all(&framed).await?;
        io.close().await
    }

    async fn write_response<T>(&mut self, _: &Self::Protocol, io: &mut T, reply: Self::Response) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        io.write_all(&encode_view_cert_response(&reply).map_err(|e| io::Error::other(e.to_string()))?).await?;
        io.close().await
    }
}

/// The bytes of a response on the stream.
pub fn encode_view_cert_response(reply: &ViewCertResponse) -> Result<Vec<u8>, crate::status::StatusError> {
    match reply {
        ViewCertResponse::Cert(body) => {
            let mut out = vec![RESPONSE_CODE_SUCCESS];
            out.extend_from_slice(&frame_payload(body)?);
            Ok(out)
        }
        ViewCertResponse::Unavailable => Ok(vec![RESPONSE_CODE_RESOURCE_UNAVAILABLE, 0]),
    }
}

/// The view-cert behaviour.
pub type ViewCertBehaviour = request_response::Behaviour<ViewCertCodec>;

/// Builds the behaviour: served and asked, with the reply timeout.
pub fn view_cert_behaviour() -> ViewCertBehaviour {
    request_response::Behaviour::with_codec(
        ViewCertCodec,
        [(view_cert_protocol(), request_response::ProtocolSupport::Full)],
        request_response::Config::default().with_request_timeout(VIEW_CERT_REPLY_TIMEOUT),
    )
}

/// What the transport keeps for the protocol: the views asked in flight.
#[derive(Debug, Default)]
pub(crate) struct ViewCertState {
    pub(crate) requests: HashMap<OutboundRequestId, u64>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use libp2p::request_response::Codec as _;
    use serde_json::Value;

    fn vectors() -> Value {
        serde_json::from_str(include_str!("../../h2-wire/testdata/view_cert_vectors.json")).expect("vectors")
    }

    fn hex_bytes(v: &Value) -> Vec<u8> {
        hex::decode(v.as_str().expect("hex").trim_start_matches("0x")).expect("hex")
    }

    /// The request vectors' wire bytes are what this codec writes, and read
    /// back to their view; every response vector's body goes through the
    /// framing and comes back unchanged.
    #[tokio::test]
    async fn the_vectors_round_trip_through_the_framing() {
        let v = vectors();
        let mut codec = ViewCertCodec;
        let mut requests = 0;
        for (name, entry) in v["requests"].as_object().expect("requests") {
            let (Some(view), Some(wire)) = (entry["view"].as_u64(), entry.get("wire")) else { continue };
            let mut out = Vec::new();
            codec.write_request(&view_cert_protocol(), &mut out, view).await.expect("write");
            assert_eq!(out, hex_bytes(wire), "{name}");
            assert_eq!(codec.read_request(&view_cert_protocol(), &mut out.as_slice()).await.expect("read"), view);
            requests += 1;
        }
        assert_eq!(requests, 3);
        let mut responses = 0;
        for (name, entry) in v["responses"].as_object().expect("responses") {
            let Some(body) = entry.get("body") else { continue };
            let body = hex_bytes(body);
            let mut out = Vec::new();
            codec.write_response(&view_cert_protocol(), &mut out, ViewCertResponse::Cert(body.clone())).await.expect("write");
            assert_eq!(out[0], RESPONSE_CODE_SUCCESS);
            let back = codec.read_response(&view_cert_protocol(), &mut out.as_slice()).await;
            if body.len() > VIEW_CERT_MAX_BODY {
                assert!(back.is_err(), "{name}: over the cap");
            } else {
                assert_eq!(back.expect(name), ViewCertResponse::Cert(body), "{name}");
                // Informative, but this encoder is the one that wrote it.
                if let Some(wire) = entry.get("wire") {
                    assert_eq!(out, hex_bytes(wire), "{name}: wire");
                }
            }
            responses += 1;
        }
        assert!(responses >= 15, "{responses}");
    }

    #[tokio::test]
    async fn resource_unavailable_is_three_zero_and_reads_on_the_code() {
        let v = vectors();
        let wire = hex_bytes(&v["responses"]["resource_unavailable"]["wire"]);
        assert_eq!(encode_view_cert_response(&ViewCertResponse::Unavailable).expect("encode"), wire);
        let mut codec = ViewCertCodec;
        assert_eq!(codec.read_response(&view_cert_protocol(), &mut wire.as_slice()).await.expect("read"), ViewCertResponse::Unavailable);
        // With a message after the code, and with nothing at all: the code decides.
        let mut with_message = vec![RESPONSE_CODE_RESOURCE_UNAVAILABLE];
        with_message.extend_from_slice(&frame_payload(b"nothing above").expect("frame"));
        assert_eq!(codec.read_response(&view_cert_protocol(), &mut with_message.as_slice()).await.expect("read"), ViewCertResponse::Unavailable);
        assert_eq!(codec.read_response(&view_cert_protocol(), &mut [3u8].as_slice()).await.expect("read"), ViewCertResponse::Unavailable);
        assert!(codec.read_response(&view_cert_protocol(), &mut [2u8, 0].as_slice()).await.is_err(), "another code is a no-reply");
    }

    /// The varint is checked before anything is decompressed: a request
    /// declaring 9 bytes, or a response declaring 1,330, is refused on the
    /// declaration alone (the vectors' `wire_over_cap_declaration`).
    #[tokio::test]
    async fn over_cap_declarations_are_refused_before_decompressing() {
        let v = vectors();
        let mut codec = ViewCertCodec;
        let request = hex_bytes(&v["requests"]["wire_over_cap_declaration"]["wire"]);
        let err = codec.read_request(&view_cert_protocol(), &mut request.as_slice()).await.expect_err("9");
        assert_ne!(err.kind(), io::ErrorKind::UnexpectedEof, "refused on the declaration: {err}");
        let response = hex_bytes(&v["responses"]["wire_over_cap_declaration"]["wire"]);
        let err = codec.read_response(&view_cert_protocol(), &mut response.as_slice()).await.expect_err("1330");
        assert_ne!(err.kind(), io::ErrorKind::UnexpectedEof, "refused on the declaration: {err}");
        // A 7-byte request is refused after decoding.
        let short = frame_payload(&[0u8; 7]).expect("frame");
        assert!(codec.read_request(&view_cert_protocol(), &mut short.as_slice()).await.is_err());
        // A body exactly at the cap goes through.
        let body = vec![0x5a; VIEW_CERT_MAX_BODY];
        let mut wire = Vec::new();
        codec.write_response(&view_cert_protocol(), &mut wire, ViewCertResponse::Cert(body.clone())).await.expect("write");
        assert_eq!(codec.read_response(&view_cert_protocol(), &mut wire.as_slice()).await.expect("read"), ViewCertResponse::Cert(body));
    }
}
