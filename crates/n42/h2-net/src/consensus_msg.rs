// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! `/rpc/consensus_msg/1/ssz_snappy` (mixed production standard, "AM42
//! transport"; `docs/AM42_CONSENSUS_MSG_DESIGN.md`): one consensus message
//! straight to a peer, so a byte-identical AM42 re-broadcast is not held back
//! by the gossip duplicate caches.
//!
//! Request: one uncompressed v4 envelope, framed as the status request is
//! (`varint(len) ‖ snappy-framed(envelope)`). The declared length is checked
//! against the v4 decoder's bound (G5,
//! [`n42_h2_wire::h2_v4::MAX_ENVELOPE_LEN`]) **before** anything is
//! decompressed. Response: one result byte ([`RESULT_TAKEN`],
//! [`RESULT_INVALID`], [`RESULT_RATE_LIMITED`]), then the stream closes.
//!
//! The transport surfaces every request with its bytes undecoded; the
//! receiver's order (rate limit, decode, BLS verify, seen-cache, engine) is
//! the node's. A dropped channel is a no-reply.

use std::io;
use std::time::Duration;

use futures::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use libp2p::request_response::{self, ResponseChannel};
use libp2p::StreamProtocol;
use n42_h2_wire::h2_v4::{ENVELOPE_HEADER_LEN, MAX_ENVELOPE_LEN};

use crate::status::frame_payload;

/// The protocol id.
pub const CONSENSUS_MSG_PROTOCOL: &str = "/rpc/consensus_msg/1/ssz_snappy";
/// How long a sender waits for the result byte.
pub const CONSENSUS_MSG_REPLY_TIMEOUT: Duration = Duration::from_secs(5);
/// Taken or ignored (a duplicate, a stale view).
pub const RESULT_TAKEN: u8 = 0;
/// Invalid: decode, AM36 validation or the signature check failed.
pub const RESULT_INVALID: u8 = 1;
/// Rate-limited: dropped without validation.
pub const RESULT_RATE_LIMITED: u8 = 2;

/// The protocol id, negotiated.
pub fn consensus_msg_protocol() -> StreamProtocol {
    StreamProtocol::new(CONSENSUS_MSG_PROTOCOL)
}

/// Compressed bytes a frame of `decoded` bytes may take on the wire.
const fn wire_cap(decoded: usize) -> usize {
    decoded + decoded / 6 + 64
}

/// The message kind byte and view of an envelope, read from its header and
/// the first payload field without decoding anything else (the rate limit's
/// key; every H2 payload starts with its view). `None` when the bytes are too
/// short to hold them.
pub fn peek_kind_and_view(envelope: &[u8]) -> Option<(u8, u64)> {
    // header ‖ kind(1) ‖ payload_len(4) ‖ view(8) ‖ ...
    let kind = *envelope.get(ENVELOPE_HEADER_LEN)?;
    let at = ENVELOPE_HEADER_LEN + 1 + 4;
    let view = envelope.get(at..at + 8)?;
    Some((kind, u64::from_le_bytes(view.try_into().ok()?)))
}

/// The signer a Timeout envelope names, read without decoding it: view, the
/// length of the high QC, the QC, the signer. `None` when the length is above
/// a QC's bound or the bytes do not hold it all: such bytes do not decode.
pub fn peek_timeout_signer(envelope: &[u8]) -> Option<u32> {
    let fields = envelope.get(ENVELOPE_HEADER_LEN + 1 + 4 + 8..)?;
    let (qc_len, rest) = fields.split_first_chunk::<4>()?;
    let qc_len = u32::from_le_bytes(*qc_len) as usize;
    if qc_len > n42_h2_wire::h2_wire::MAX_QC {
        return None;
    }
    rest.get(qc_len..)?.first_chunk::<4>().map(|signer| u32::from_le_bytes(*signer))
}

/// Where the answer to a [`crate::TransportEvent::ConsensusMsgRequest`] goes.
#[derive(Debug)]
pub struct ConsensusMsgChannel(pub(crate) ResponseChannel<u8>);

/// Codec of the consensus-message protocol.
#[derive(Debug, Clone, Default)]
pub struct ConsensusMsgCodec;

impl request_response::Codec for ConsensusMsgCodec {
    type Protocol = StreamProtocol;
    type Request = Vec<u8>;
    type Response = u8;

    async fn read_request<T>(&mut self, _: &Self::Protocol, io: &mut T) -> io::Result<Self::Request>
    where
        T: AsyncRead + Unpin + Send,
    {
        crate::rpc::read_framed_limit(io, wire_cap(MAX_ENVELOPE_LEN), MAX_ENVELOPE_LEN as u64).await
    }

    async fn read_response<T>(&mut self, _: &Self::Protocol, io: &mut T) -> io::Result<Self::Response>
    where
        T: AsyncRead + Unpin + Send,
    {
        let mut code = [0u8; 1];
        io.read_exact(&mut code).await?;
        Ok(code[0])
    }

    async fn write_request<T>(&mut self, _: &Self::Protocol, io: &mut T, envelope: Self::Request) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        if envelope.len() > MAX_ENVELOPE_LEN {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "envelope above the v4 bound"));
        }
        let framed = frame_payload(&envelope).map_err(|e| io::Error::other(e.to_string()))?;
        io.write_all(&framed).await?;
        io.close().await
    }

    async fn write_response<T>(&mut self, _: &Self::Protocol, io: &mut T, code: Self::Response) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        io.write_all(&[code]).await?;
        io.close().await
    }
}

/// The consensus-message behaviour.
pub type ConsensusMsgBehaviour = request_response::Behaviour<ConsensusMsgCodec>;

/// Builds the behaviour: served and sent, with the reply timeout.
pub fn consensus_msg_behaviour() -> ConsensusMsgBehaviour {
    request_response::Behaviour::with_codec(
        ConsensusMsgCodec,
        [(consensus_msg_protocol(), request_response::ProtocolSupport::Full)],
        request_response::Config::default().with_request_timeout(CONSENSUS_MSG_REPLY_TIMEOUT),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use libp2p::request_response::Codec as _;
    use serde_json::Value;

    fn vector() -> Value {
        serde_json::from_str(include_str!("../../h2-consensus/testdata/profile1/AM42/consensus_msg.json")).expect("V13")
    }

    fn hex_bytes(v: &Value) -> Vec<u8> {
        hex::decode(v.as_str().expect("hex").trim_start_matches("0x")).expect("hex")
    }

    #[tokio::test]
    async fn the_v13_request_reads_and_this_codec_round_trips_it() {
        let v = vector();
        let message = &v["messages"]["timeout"];
        let envelope = hex_bytes(&message["envelope"]);
        let mut codec = ConsensusMsgCodec;
        let framed = hex_bytes(&message["framedRequest"]);
        let read = codec.read_request(&consensus_msg_protocol(), &mut framed.as_slice()).await.expect("V13 framing");
        assert_eq!(read, envelope);
        let mut wire = Vec::new();
        codec.write_request(&consensus_msg_protocol(), &mut wire, envelope.clone()).await.expect("write");
        assert_eq!(codec.read_request(&consensus_msg_protocol(), &mut wire.as_slice()).await.expect("read"), envelope);
        assert_eq!(peek_kind_and_view(&envelope), Some((5, message["view"].as_u64().expect("view"))));
    }

    #[tokio::test]
    async fn the_response_is_one_byte() {
        let mut codec = ConsensusMsgCodec;
        for code in [RESULT_TAKEN, RESULT_INVALID, RESULT_RATE_LIMITED] {
            let mut wire = Vec::new();
            codec.write_response(&consensus_msg_protocol(), &mut wire, code).await.expect("write");
            assert_eq!(wire, vec![code]);
            assert_eq!(codec.read_response(&consensus_msg_protocol(), &mut wire.as_slice()).await.expect("read"), code);
        }
        assert!(codec.read_response(&consensus_msg_protocol(), &mut [].as_slice()).await.is_err());
    }

    /// A declaration above the v4 bound is refused on the varint alone,
    /// before any frame is read or decompressed.
    #[tokio::test]
    async fn an_over_bound_length_is_refused_before_decompressing() {
        let mut codec = ConsensusMsgCodec;
        let declared = crate::status::encode_varint(MAX_ENVELOPE_LEN as u64 + 1);
        let err = codec.read_request(&consensus_msg_protocol(), &mut declared.as_slice()).await.expect_err("over");
        assert_ne!(err.kind(), io::ErrorKind::UnexpectedEof, "refused on the declaration: {err}");
        // At the bound it goes through.
        let at = vec![0x5a; MAX_ENVELOPE_LEN];
        let mut wire = Vec::new();
        codec.write_request(&consensus_msg_protocol(), &mut wire, at.clone()).await.expect("write");
        assert_eq!(codec.read_request(&consensus_msg_protocol(), &mut wire.as_slice()).await.expect("read"), at);
        // The sender refuses to write one above it.
        let mut wire = Vec::new();
        assert!(codec.write_request(&consensus_msg_protocol(), &mut wire, vec![0; MAX_ENVELOPE_LEN + 1]).await.is_err());
    }

    #[test]
    fn the_signer_of_a_timeout_is_read_before_it_is_decoded() {
        let v = vector();
        let envelope = hex_bytes(&v["messages"]["timeout"]["envelope"]);
        let identity = n42_h2_wire::h2_v4::H2V4ChainIdentity {
            chain_id: v["chainId"].as_u64().expect("chain"),
            genesis_hash: v["genesisHash"].as_str().expect("hash").parse().expect("hash"),
        };
        let decoded = n42_h2_wire::h2_v4::decode_envelope(&envelope, identity).expect("decodes");
        let n42_h2_wire::h2_wire::H2Message::Timeout(timeout) = decoded.message else { panic!("a Timeout") };
        assert_eq!(peek_timeout_signer(&envelope), Some(timeout.sender));
        let at = ENVELOPE_HEADER_LEN + 13;
        for length in [n42_h2_wire::h2_wire::MAX_QC as u32 + 1, u32::MAX, envelope.len() as u32] {
            let mut bytes = envelope.clone();
            bytes[at..at + 4].copy_from_slice(&length.to_le_bytes());
            assert_eq!(peek_timeout_signer(&bytes), None, "{length}");
        }
        assert_eq!(peek_timeout_signer(&envelope[..at + 3]), None);
    }

    #[test]
    fn a_short_envelope_has_no_key() {
        assert_eq!(peek_kind_and_view(&[0u8; ENVELOPE_HEADER_LEN + 12]), None);
        let mut bytes = vec![0u8; ENVELOPE_HEADER_LEN + 13];
        bytes[ENVELOPE_HEADER_LEN] = 5;
        bytes[ENVELOPE_HEADER_LEN + 5] = 7;
        assert_eq!(peek_kind_and_view(&bytes), Some((5, 7)));
    }
}
