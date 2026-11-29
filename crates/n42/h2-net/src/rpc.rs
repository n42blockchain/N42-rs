// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The `/rpc/status/1/ssz_snappy` request-response codec.
//!
//! Answering this is what keeps a connection to a gov5 node alive. gov5 sends a
//! status request on connect and drops peers that cannot answer, so without this
//! an observer is disconnected a few seconds in, before any gossip arrives.
//!
//! Both directions are implemented: gov5 initiates, but a node that only responds
//! never learns the peer's head, and `maintainPeerStatuses` on the gov5 side
//! re-requests periodically.

use std::io;

use futures::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use libp2p::request_response;
use libp2p::StreamProtocol;

use crate::status::{
    decode_h256, encode_h256, frame_payload, unframe_payload_limit, Status,
    RESPONSE_CODE_SUCCESS, STATUS_PROTOCOL,
};
use alloy_primitives::B256;

/// The negotiated protocol.
pub fn status_protocol() -> StreamProtocol {
    StreamProtocol::new(STATUS_PROTOCOL)
}

/// Largest framed status message accepted off the wire.
///
/// A status is 72 bytes uncompressed; this bound only has to stop a peer from
/// making us buffer indefinitely while we look for a frame boundary.
const MAX_FRAMED_BYTES: usize = 64 * 1024;

/// Reads one varint+snappy-framed payload.
///
/// Reads incrementally and asks [`framed_len`] after each chunk where the
/// message ends, rather than reading to EOF. Reading to EOF would depend on the
/// peer half-closing the stream, which gov5 does not promise, and would break
/// outright if it ever pipelined two messages down one stream.
async fn read_framed<T>(io: &mut T) -> io::Result<Vec<u8>>
where
    T: AsyncRead + Unpin + Send,
{
    read_framed_limit(io, MAX_FRAMED_BYTES, crate::status::MAX_CHUNK_SIZE).await
}

/// Reads one `varint(len) ‖ framed-snappy` chunk, bounded both on the wire and
/// once decoded.
///
/// Reads exactly the chunk and not a byte more: a range reply is several of
/// these back to back on one stream, and a reader that buffered ahead would
/// swallow the start of the next.
async fn read_framed_limit<T>(io: &mut T, max_wire: usize, max_decoded: u64) -> io::Result<Vec<u8>>
where
    T: AsyncRead + Unpin + Send,
{
    let mut buf = Vec::with_capacity(128);
    // The length varint, a byte at a time.
    loop {
        let mut byte = [0u8; 1];
        io.read_exact(&mut byte).await?;
        buf.push(byte[0]);
        if byte[0] < 0x80 {
            break;
        }
        if buf.len() >= 10 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "length varint too long"));
        }
    }
    let (declared, _) = crate::status::decode_varint(&buf).map_err(to_io)?;
    if declared > max_decoded {
        return Err(to_io(crate::status::StatusError::TooLong { got: declared }));
    }
    // Then whole snappy frames — a 4-byte header naming the body length —
    // until the declared length is accounted for. Each chunk is counted once
    // as it arrives; the frame used to be walked from its start after every
    // chunk, and empty skippable chunks were taken without limit, so a peer
    // could make one read quadratic (audit 2026-10 round 3, R3-N1).
    let mut produced = 0u64;
    let mut skippable = 0usize;
    while produced < declared {
        let mut header = [0u8; 4];
        io.read_exact(&mut header).await?;
        let body_len = u32::from_le_bytes([header[1], header[2], header[3], 0]) as usize;
        if buf.len() + 4 + body_len > max_wire {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("frame exceeded {max_wire} bytes without completing"),
            ));
        }
        buf.extend_from_slice(&header);
        let start = buf.len();
        buf.resize(start + body_len, 0);
        io.read_exact(&mut buf[start..]).await?;
        let body = &buf[start..];
        match header[0] {
            0x00 | 0x01 if body_len < 4 => {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "data chunk shorter than its CRC"));
            }
            0x00 => {
                produced += snap::raw::decompress_len(&body[4..])
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?
                    as u64;
            }
            0x01 => produced += (body_len - 4) as u64,
            0x80..=0xff => {
                skippable += 1;
                if skippable > MAX_SKIPPABLE_CHUNKS {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("more than {MAX_SKIPPABLE_CHUNKS} skippable snappy chunks"),
                    ));
                }
            }
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("reserved chunk type {other:#x}"),
                ));
            }
        }
        if produced > declared {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "data exceeds declared length"));
        }
    }
    unframe_payload_limit(&buf, max_decoded).map_err(to_io)
}

/// Stream identifiers and padding a frame may carry: gov5's writer sends one
/// identifier and no padding.
const MAX_SKIPPABLE_CHUNKS: usize = 16;

fn to_io(e: crate::status::StatusError) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, e.to_string())
}

/// Codec for gov5's status handshake.
#[derive(Debug, Clone, Default)]
pub struct StatusCodec;

impl request_response::Codec for StatusCodec {
    type Protocol = StreamProtocol;
    type Request = Status;
    type Response = Status;

    async fn read_request<T>(&mut self, _: &Self::Protocol, io: &mut T) -> io::Result<Self::Request>
    where
        T: AsyncRead + Unpin + Send,
    {
        let ssz = read_framed(io).await?;
        Status::from_ssz(&ssz).map_err(to_io)
    }

    async fn read_response<T>(&mut self, _: &Self::Protocol, io: &mut T) -> io::Result<Self::Response>
    where
        T: AsyncRead + Unpin + Send,
    {
        // A response is prefixed with a result byte; anything non-zero means the
        // rest of the stream is an error string, not a status.
        let mut code = [0u8; 1];
        io.read_exact(&mut code).await?;
        if code[0] != RESPONSE_CODE_SUCCESS {
            return Err(io::Error::other(format!(
                "peer returned response code {}",
                code[0]
            )));
        }
        let ssz = read_framed(io).await?;
        Status::from_ssz(&ssz).map_err(to_io)
    }

    async fn write_request<T>(
        &mut self,
        _: &Self::Protocol,
        io: &mut T,
        req: Self::Request,
    ) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        let framed = frame_payload(&req.to_ssz()).map_err(to_io)?;
        io.write_all(&framed).await?;
        io.close().await
    }

    async fn write_response<T>(
        &mut self,
        _: &Self::Protocol,
        io: &mut T,
        res: Self::Response,
    ) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        let mut out = vec![RESPONSE_CODE_SUCCESS];
        out.extend_from_slice(&frame_payload(&res.to_ssz()).map_err(to_io)?);
        io.write_all(&out).await?;
        io.close().await
    }
}

/// The request-response behaviour for the status protocol.
pub type StatusBehaviour = request_response::Behaviour<StatusCodec>;

/// Builds the status behaviour, supporting both inbound and outbound.
pub fn status_behaviour() -> StatusBehaviour {
    request_response::Behaviour::with_codec(
        StatusCodec,
        [(status_protocol(), request_response::ProtocolSupport::Full)],
        request_response::Config::default(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::B256;
    use futures::io::Cursor;
    use request_response::Codec as _;

    fn sample() -> Status {
        Status::new(
            "3bec3e862313f3f4f21a3f222fd90921cc01d246edcf19c52fd5c4e43f5c7a99"
                .parse()
                .unwrap(),
            42,
        )
    }

    /// Audit 2026-10 round 3 (R3-N1): the reader walked every chunk header
    /// from the start of the frame after each chunk it read, and took any
    /// number of empty skippable chunks -- a peer streaming megabytes of
    /// them made the walk quadratic and held a worker thread for minutes. A
    /// frame carries a stream identifier and data; a few skippable chunks
    /// are allowed, a run of them is refused.
    #[tokio::test]
    async fn a_frame_padded_with_skippable_chunks_is_refused() {
        let payload = vec![7u8; 100];
        let framed = crate::status::frame_payload(&payload).unwrap();
        let varint = crate::status::decode_varint(&framed).unwrap().1;
        let padded = |chunks: usize| {
            // After the stream identifier (a 10-byte chunk), which must come first.
            let mut wire = framed[..varint + 10].to_vec();
            for _ in 0..chunks {
                wire.extend_from_slice(&[0xfe, 0, 0, 0]);
            }
            wire.extend_from_slice(&framed[varint + 10..]);
            wire
        };
        let wire = padded(2);
        let read = read_framed_limit(&mut wire.as_slice(), block_wire_bytes(MAX_BLOCK_CHUNK), MAX_BLOCK_CHUNK).await;
        assert_eq!(read.expect("two padding chunks are fine"), payload);
        let wire = padded(10_000);
        let err = read_framed_limit(&mut wire.as_slice(), block_wire_bytes(MAX_BLOCK_CHUNK), MAX_BLOCK_CHUNK)
            .await
            .expect_err("a run of padding");
        assert!(err.to_string().contains("skippable"), "{err}");
    }

    #[tokio::test]
    async fn request_roundtrips_through_the_codec() {
        let mut codec = StatusCodec;
        let mut out = Vec::new();
        codec
            .write_request(&status_protocol(), &mut out, sample())
            .await
            .unwrap();

        let mut cursor = Cursor::new(out);
        let got = codec
            .read_request(&status_protocol(), &mut cursor)
            .await
            .unwrap();
        assert_eq!(got, sample());
    }

    #[tokio::test]
    async fn response_roundtrips_and_carries_the_success_byte() {
        let mut codec = StatusCodec;
        let mut out = Vec::new();
        codec
            .write_response(&status_protocol(), &mut out, sample())
            .await
            .unwrap();
        assert_eq!(out[0], RESPONSE_CODE_SUCCESS);

        let mut cursor = Cursor::new(out);
        let got = codec
            .read_response(&status_protocol(), &mut cursor)
            .await
            .unwrap();
        assert_eq!(got, sample());
    }

    /// The bytes gov5 actually puts on the wire must parse — this reads the
    /// pinned fixture rather than something this crate produced.
    #[tokio::test]
    async fn reads_gov5_generated_wire_bytes() {
        #[derive(serde::Deserialize)]
        struct V {
            genesis_hash: String,
            height: u64,
            request_hex: String,
            response_hex: String,
        }
        #[derive(serde::Deserialize)]
        struct Vs {
            vectors: Vec<V>,
        }
        let vs: Vs =
            serde_json::from_str(include_str!("../testdata/gov5_status_v1.json")).unwrap();

        let mut codec = StatusCodec;
        for v in vs.vectors {
            let want = Status::new(v.genesis_hash.parse::<B256>().unwrap(), v.height);

            let mut req = Cursor::new(hex::decode(&v.request_hex).unwrap());
            assert_eq!(
                codec.read_request(&status_protocol(), &mut req).await.unwrap(),
                want
            );

            let mut res = Cursor::new(hex::decode(&v.response_hex).unwrap());
            assert_eq!(
                codec.read_response(&status_protocol(), &mut res).await.unwrap(),
                want
            );
        }
    }

    #[tokio::test]
    async fn a_non_success_response_code_is_an_error_not_a_bad_parse() {
        let mut codec = StatusCodec;
        let mut bytes = vec![2u8]; // responseCodeInvalidRequest
        bytes.extend_from_slice(&frame_payload(&sample().to_ssz()).unwrap());
        let mut cursor = Cursor::new(bytes);
        let err = codec
            .read_response(&status_protocol(), &mut cursor)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("response code 2"), "{err}");
    }

    #[tokio::test]
    async fn a_truncated_frame_reports_eof_rather_than_hanging() {
        let mut codec = StatusCodec;
        let full = frame_payload(&sample().to_ssz()).unwrap();
        let mut cursor = Cursor::new(full[..full.len() / 2].to_vec());
        let err = codec
            .read_request(&status_protocol(), &mut cursor)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
    }

    /// Two messages back to back: the reader must consume exactly the first.
    #[tokio::test]
    async fn does_not_swallow_a_following_message() {
        let mut codec = StatusCodec;
        let first = sample();
        let second = Status::new(B256::repeat_byte(0x11), 7);
        let mut bytes = frame_payload(&first.to_ssz()).unwrap();
        bytes.extend_from_slice(&frame_payload(&second.to_ssz()).unwrap());

        let mut cursor = Cursor::new(bytes);
        assert_eq!(
            codec.read_request(&status_protocol(), &mut cursor).await.unwrap(),
            first
        );
    }
}

/// gov5's fetch-on-miss protocol (`internal/sync/rpc_block_by_hash.go`): a
/// bare 32-byte hash on the stream, answered with a status byte, the 4-byte
/// fork digest, and the block's RLP as one `varint ‖ framed-snappy` chunk —
/// or a non-zero status byte and a framed error message. gov5 asks every
/// connected peer for a block it hears of but does not hold: the parent of a
/// gossiped block, or the block a proposal names; without an answer a Go
/// member that fell behind by one sibling stays behind.
pub const BLOCK_BY_HASH_PROTOCOL: &str = "/rpc/block_by_hash/1/ssz_snappy";

/// The protocol as libp2p names it.
pub fn block_by_hash_protocol() -> StreamProtocol {
    StreamProtocol::new(BLOCK_BY_HASH_PROTOCOL)
}

/// gov5 `responseCodeInvalidRequest`.
pub const RESPONSE_CODE_INVALID_REQUEST: u8 = 1;
/// gov5 `responseCodeServerError`.
pub const RESPONSE_CODE_SERVER_ERROR: u8 = 2;
/// `RESOURCE_UNAVAILABLE`: the answer to a `block_by_hash` request for a
/// block this node does not hold (mixed production standard, the
/// `block_by_hash/1` row: "miss = 0x03 RESOURCE_UNAVAILABLE").
pub const RESPONSE_CODE_RESOURCE_UNAVAILABLE: u8 = 3;
/// gov5 `encoder.MaxBlockChunkSize`.
pub const MAX_BLOCK_CHUNK: u64 = 64 << 20;
/// Bound on the compressed chunk as it arrives, for a decoded bound of
/// `chunk` (snappy's worst case).
const fn block_wire_bytes(chunk: u64) -> usize {
    (chunk as usize) + (chunk as usize) / 6 + 32
}

/// A served block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockChunk {
    /// The chain's fork digest, as gov5 writes before the block.
    pub fork_digest: [u8; 4],
    /// gov5's block RLP: `[header, txs, verifiers, rewards]`.
    ///
    /// `Bytes` rather than `Vec<u8>` because a leader hands the same block to
    /// every member and libp2p's request-response takes an owned request per
    /// peer. Copied, that is six copies of a twelve-megabyte block per block --
    /// 72 MB of memcpy on the consensus loop, at the tier where the block is
    /// big enough for anyone to notice. Cloning a `Bytes` moves a refcount.
    pub rlp: alloy_primitives::Bytes,
}

/// What a `block_by_hash` request comes back with: the block, or the peer's
/// error message.
pub type BlockReply = Result<BlockChunk, String>;

/// The codec.
#[derive(Debug, Clone, Default)]
pub struct BlockByHashCodec;

impl request_response::Codec for BlockByHashCodec {
    type Protocol = StreamProtocol;
    type Request = B256;
    type Response = BlockReply;

    async fn read_request<T>(&mut self, _: &Self::Protocol, io: &mut T) -> io::Result<Self::Request>
    where
        T: AsyncRead + Unpin + Send,
    {
        let mut hash = [0u8; 32];
        io.read_exact(&mut hash).await?;
        Ok(B256::from(hash))
    }

    async fn read_response<T>(&mut self, _: &Self::Protocol, io: &mut T) -> io::Result<Self::Response>
    where
        T: AsyncRead + Unpin + Send,
    {
        let mut code = [0u8; 1];
        io.read_exact(&mut code).await?;
        if code[0] != RESPONSE_CODE_SUCCESS {
            let message = read_framed(io).await.unwrap_or_default();
            return Ok(Err(format!(
                "code {}: {}",
                code[0],
                String::from_utf8_lossy(&message)
            )));
        }
        let mut fork_digest = [0u8; 4];
        io.read_exact(&mut fork_digest).await?;
        let rlp = read_framed_limit(io, block_wire_bytes(crate::config::max_block_chunk()), crate::config::max_block_chunk()).await?;
        Ok(Ok(BlockChunk { fork_digest, rlp: rlp.into() }))
    }

    async fn write_request<T>(
        &mut self,
        _: &Self::Protocol,
        io: &mut T,
        hash: Self::Request,
    ) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        io.write_all(hash.as_slice()).await?;
        io.close().await
    }

    async fn write_response<T>(
        &mut self,
        _: &Self::Protocol,
        io: &mut T,
        reply: Self::Response,
    ) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        let out = encode_block_by_hash_reply(&reply).map_err(to_io)?;
        io.write_all(&out).await?;
        io.close().await
    }
}

/// A `block_by_hash` reply: a block as [`encode_block_reply`]; the only error
/// a by-hash reply carries is a miss, which the standard answers with
/// [`RESPONSE_CODE_RESOURCE_UNAVAILABLE`].
pub fn encode_block_by_hash_reply(reply: &BlockReply) -> Result<Vec<u8>, crate::status::StatusError> {
    match reply {
        Ok(_) => encode_block_reply(reply),
        Err(message) => {
            let mut out = vec![RESPONSE_CODE_RESOURCE_UNAVAILABLE];
            out.extend_from_slice(&frame_payload(message.as_bytes())?);
            Ok(out)
        }
    }
}

/// The bytes gov5's `writeBlockChunk` / `writeErrorResponseToStream` put on
/// the stream for a reply (an error as `RESPONSE_CODE_SERVER_ERROR`, what a
/// range reply ends with when it fails).
pub fn encode_block_reply(reply: &BlockReply) -> Result<Vec<u8>, crate::status::StatusError> {
    match reply {
        Ok(chunk) => {
            let mut out = Vec::with_capacity(5 + chunk.rlp.len());
            out.push(RESPONSE_CODE_SUCCESS);
            out.extend_from_slice(&chunk.fork_digest);
            out.extend_from_slice(&frame_payload(&chunk.rlp)?);
            Ok(out)
        }
        Err(message) => {
            let mut out = vec![RESPONSE_CODE_SERVER_ERROR];
            out.extend_from_slice(&frame_payload(message.as_bytes())?);
            Ok(out)
        }
    }
}

/// The request-response behaviour for the protocol.
pub type BlockByHashBehaviour = request_response::Behaviour<BlockByHashCodec>;

/// Asking a peer for named transactions of a block, BIP-152's `getblocktxn`.
///
/// A compact body names its transactions by hash and the receiver assembles
/// the block out of its own queue. What it does not hold it asks for -- and
/// on this fleet that is a real fraction of every block, because a follower
/// whose queue is above the ingest gate's high-water mark holds frames the
/// leader has already admitted and built from (loop195: a median of 448
/// transactions of 163,000, a p90 of ~7,000). Asking for those alone is tens
/// of kilobytes where the whole body is 26 megabytes.
///
/// N42's own, not gov5's: a member that does not speak it fails to negotiate
/// the protocol, the request errors, and the caller asks for the whole body
/// as it always did.
pub const BLOCK_TXNS_PROTOCOL: &str = "/n42/block_txns/1/snappy";

/// The protocol as libp2p names it.
pub fn block_txns_protocol() -> StreamProtocol {
    StreamProtocol::new(BLOCK_TXNS_PROTOCOL)
}

/// Which transactions of which block are wanted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockTxnsRequest {
    /// The block, by the hash the proposal named.
    pub hash: B256,
    /// The positions wanted, in block order.
    pub indices: Vec<u32>,
}

/// The transactions asked for, in the order they were asked for, as EIP-2718
/// bytes -- or the peer's error message.
pub type BlockTxnsReply = Result<Vec<alloy_primitives::Bytes>, String>;

/// Bound on one answer: a fill that approaches a whole block is not worth
/// asking for, and the caller has a threshold of its own well below this.
pub const MAX_BLOCK_TXNS_BYTES: u64 = 32 << 20;

/// Bound on the indices a peer may ask for, so a request cannot make this
/// node allocate without bound.
pub const MAX_BLOCK_TXNS_INDICES: usize = n42_h2_consensus::compact_body::MAX_COMPACT_TXS;

/// The codec for [`BLOCK_TXNS_PROTOCOL`].
#[derive(Debug, Clone, Default)]
pub struct BlockTxnsCodec;

/// The indices as they travel: a count and that many little-endian `u32`.
fn encode_indices(indices: &[u32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + indices.len() * 4);
    out.extend_from_slice(&(indices.len() as u32).to_le_bytes());
    for index in indices {
        out.extend_from_slice(&index.to_le_bytes());
    }
    out
}

fn decode_indices(bytes: &[u8]) -> io::Result<Vec<u32>> {
    let bad = |what: &str| io::Error::new(io::ErrorKind::InvalidData, what.to_owned());
    let (count, rest) = bytes.split_at_checked(4).ok_or_else(|| bad("truncated index count"))?;
    let count = u32::from_le_bytes(count.try_into().map_err(|_| bad("index count"))?) as usize;
    if count > MAX_BLOCK_TXNS_INDICES || rest.len() != count * 4 {
        return Err(bad("index list does not match its count"));
    }
    Ok(rest.as_chunks::<4>().0.iter().map(|b| u32::from_le_bytes(*b)).collect())
}

/// The transactions as they travel: a count, then a length and the bytes of
/// each.
fn encode_txns(txns: &[alloy_primitives::Bytes]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + txns.iter().map(|tx| tx.len() + 4).sum::<usize>());
    out.extend_from_slice(&(txns.len() as u32).to_le_bytes());
    for tx in txns {
        out.extend_from_slice(&(tx.len() as u32).to_le_bytes());
        out.extend_from_slice(tx);
    }
    out
}

fn decode_txns(bytes: &[u8]) -> io::Result<Vec<alloy_primitives::Bytes>> {
    let bad = |what: &str| io::Error::new(io::ErrorKind::InvalidData, what.to_owned());
    let (count, mut rest) = bytes.split_at_checked(4).ok_or_else(|| bad("truncated count"))?;
    let count = u32::from_le_bytes(count.try_into().map_err(|_| bad("count"))?) as usize;
    if count > MAX_BLOCK_TXNS_INDICES {
        return Err(bad("more transactions than any block has"));
    }
    if count > rest.len() / 4 {
        return Err(bad("transaction count exceeds available lengths"));
    }
    let mut txns = Vec::with_capacity(count);
    for _ in 0..count {
        let (len, after) = rest.split_at_checked(4).ok_or_else(|| bad("truncated length"))?;
        let len = u32::from_le_bytes(len.try_into().map_err(|_| bad("length"))?) as usize;
        let (tx, after) = after.split_at_checked(len).ok_or_else(|| bad("truncated transaction"))?;
        txns.push(alloy_primitives::Bytes::copy_from_slice(tx));
        rest = after;
    }
    if !rest.is_empty() {
        return Err(bad("trailing bytes after the transactions"));
    }
    Ok(txns)
}

impl request_response::Codec for BlockTxnsCodec {
    type Protocol = StreamProtocol;
    type Request = BlockTxnsRequest;
    type Response = BlockTxnsReply;

    async fn read_request<T>(&mut self, _: &Self::Protocol, io: &mut T) -> io::Result<Self::Request>
    where
        T: AsyncRead + Unpin + Send,
    {
        let mut hash = [0u8; 32];
        io.read_exact(&mut hash).await?;
        let payload = read_framed_limit(io, MAX_BLOCK_TXNS_BYTES as usize, MAX_BLOCK_TXNS_BYTES).await?;
        Ok(BlockTxnsRequest { hash: B256::from(hash), indices: decode_indices(&payload)? })
    }

    async fn read_response<T>(&mut self, _: &Self::Protocol, io: &mut T) -> io::Result<Self::Response>
    where
        T: AsyncRead + Unpin + Send,
    {
        let mut code = [0u8; 1];
        io.read_exact(&mut code).await?;
        let payload =
            read_framed_limit(io, MAX_BLOCK_TXNS_BYTES as usize, MAX_BLOCK_TXNS_BYTES).await?;
        if code[0] != RESPONSE_CODE_SUCCESS {
            return Ok(Err(format!("code {}: {}", code[0], String::from_utf8_lossy(&payload))));
        }
        Ok(Ok(decode_txns(&payload)?))
    }

    async fn write_request<T>(
        &mut self,
        _: &Self::Protocol,
        io: &mut T,
        request: Self::Request,
    ) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        io.write_all(request.hash.as_slice()).await?;
        io.write_all(&frame_payload(&encode_indices(&request.indices)).map_err(to_io)?).await?;
        io.close().await
    }

    async fn write_response<T>(
        &mut self,
        _: &Self::Protocol,
        io: &mut T,
        reply: Self::Response,
    ) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        let (code, payload) = match &reply {
            Ok(txns) => (RESPONSE_CODE_SUCCESS, encode_txns(txns)),
            Err(message) => (RESPONSE_CODE_SERVER_ERROR, message.as_bytes().to_vec()),
        };
        io.write_all(&[code]).await?;
        io.write_all(&frame_payload(&payload).map_err(to_io)?).await?;
        io.close().await
    }
}

/// The behaviour for [`BLOCK_TXNS_PROTOCOL`].
pub type BlockTxnsBehaviour = request_response::Behaviour<BlockTxnsCodec>;

/// Serving and requesting named transactions.
pub fn block_txns_behaviour() -> BlockTxnsBehaviour {
    request_response::Behaviour::with_codec(
        BlockTxnsCodec,
        [(block_txns_protocol(), request_response::ProtocolSupport::Full)],
        request_response::Config::default(),
    )
}

#[cfg(test)]
mod block_txns_tests {
    use super::*;
    use futures::executor::block_on;
    use libp2p::request_response::Codec as _;

    fn txns() -> Vec<alloy_primitives::Bytes> {
        vec![
            alloy_primitives::Bytes::from_static(&[0x02, 0x01, 0x02]),
            alloy_primitives::Bytes::from_static(&[0xf8, 0x44]),
            alloy_primitives::Bytes::new(),
        ]
    }

    #[test]
    fn a_request_round_trips() {
        let request = BlockTxnsRequest {
            hash: B256::repeat_byte(0x5a),
            indices: vec![0, 7, 162_999],
        };
        let mut wire = Vec::new();
        block_on(BlockTxnsCodec.write_request(&block_txns_protocol(), &mut wire, request.clone()))
            .expect("write");
        let back = block_on(BlockTxnsCodec.read_request(&block_txns_protocol(), &mut wire.as_slice()))
            .expect("read");
        assert_eq!(back, request);
    }

    #[test]
    fn an_answer_round_trips_in_both_shapes() {
        for reply in [Ok(txns()), Ok(Vec::new()), Err("no such block".to_owned())] {
            let mut wire = Vec::new();
            block_on(BlockTxnsCodec.write_response(&block_txns_protocol(), &mut wire, reply.clone()))
                .expect("write");
            let back =
                block_on(BlockTxnsCodec.read_response(&block_txns_protocol(), &mut wire.as_slice()))
                    .expect("read");
            match (back, reply) {
                (Ok(got), Ok(want)) => assert_eq!(got, want),
                (Err(got), Err(want)) => assert!(got.contains(&want), "{got} carries {want}"),
                (got, want) => panic!("{got:?} is not {want:?}"),
            }
        }
    }

    #[test]
    fn a_malformed_index_list_or_answer_is_refused() {
        assert!(decode_txns(&(MAX_BLOCK_TXNS_INDICES as u32).to_le_bytes()).is_err());
        assert!(decode_indices(&[]).is_err());
        assert!(decode_indices(&[2, 0, 0, 0, 1, 0, 0, 0]).is_err(), "count says two, one follows");
        assert!(decode_txns(&[1, 0, 0, 0, 9, 0, 0, 0, 1]).is_err(), "length runs past the end");
        let mut trailing = encode_txns(&txns());
        trailing.push(0);
        assert!(decode_txns(&trailing).is_err());
    }
}

/// A leader handing its block body straight to each member, unasked.
///
/// The block topic is a mesh: the leader publishes once and the body reaches
/// six peers by being forwarded, which costs a hop through however many nodes
/// gossipsub chooses and puts the body behind whatever else those nodes are
/// carrying. Measured on this fleet at the 480M tier, a body reaches a follower
/// in 30 ms at the median and 1.1 s at the p90, and the p90 is queueing rather
/// than bytes -- encoding and compressing the whole block is 4 ms.
///
/// So the leader also sends it directly, one stream per member. N42-26 reaches
/// the same design from their own measurements and puts it at +6.95%.
///
/// The payload is a [`BlockChunk`], byte for byte what `block_by_hash` answers
/// with, so a pushed body takes the path a fetched one already takes and there
/// is no second decoder to keep honest. The response is an acknowledgement,
/// which is what makes a fanout countable: a leader can tell whether all six
/// members have the body, and gossip stays as the fallback for the ones that do
/// not answer -- including every gov5 member, which does not speak this at all.
pub const BLOCK_PUSH_PROTOCOL: &str = "/rpc/block_push/1/ssz_snappy";

/// The protocol as libp2p names it.
pub fn block_push_protocol() -> StreamProtocol {
    StreamProtocol::new(BLOCK_PUSH_PROTOCOL)
}

/// Codec for [`BLOCK_PUSH_PROTOCOL`]: a chunk out, a response code back.
#[derive(Debug, Clone, Default)]
pub struct BlockPushCodec;

impl request_response::Codec for BlockPushCodec {
    type Protocol = StreamProtocol;
    type Request = BlockChunk;
    type Response = u8;

    async fn read_request<T>(&mut self, _: &Self::Protocol, io: &mut T) -> io::Result<Self::Request>
    where
        T: AsyncRead + Unpin + Send,
    {
        let mut fork_digest = [0u8; 4];
        io.read_exact(&mut fork_digest).await?;
        let rlp = read_framed_limit(io, block_wire_bytes(crate::config::max_block_chunk()), crate::config::max_block_chunk()).await?;
        Ok(BlockChunk { fork_digest, rlp: rlp.into() })
    }

    async fn read_response<T>(&mut self, _: &Self::Protocol, io: &mut T) -> io::Result<Self::Response>
    where
        T: AsyncRead + Unpin + Send,
    {
        let mut code = [0u8; 1];
        io.read_exact(&mut code).await?;
        Ok(code[0])
    }

    async fn write_request<T>(
        &mut self,
        _: &Self::Protocol,
        io: &mut T,
        chunk: Self::Request,
    ) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        io.write_all(&chunk.fork_digest).await?;
        io.write_all(&frame_payload(&chunk.rlp).map_err(to_io)?).await?;
        io.close().await
    }

    async fn write_response<T>(
        &mut self,
        _: &Self::Protocol,
        io: &mut T,
        code: Self::Response,
    ) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        io.write_all(&[code]).await?;
        io.close().await
    }
}

/// The behaviour for [`BLOCK_PUSH_PROTOCOL`].
pub type BlockPushBehaviour = request_response::Behaviour<BlockPushCodec>;

/// Pushing and accepting.
pub fn block_push_behaviour() -> BlockPushBehaviour {
    request_response::Behaviour::with_codec(
        BlockPushCodec,
        [(block_push_protocol(), request_response::ProtocolSupport::Full)],
        request_response::Config::default(),
    )
}

#[cfg(test)]
mod block_push_tests {
    use super::*;
    use futures::executor::block_on;
    use libp2p::request_response::Codec as _;

    /// A pushed body is the same bytes `block_by_hash` answers with, which is
    /// the whole reason the receiving side needs no second decoder.
    #[test]
    fn a_pushed_chunk_round_trips() {
        let chunk = BlockChunk {
            fork_digest: [0x11, 0x24, 0x89, 0xf0],
            rlp: alloy_primitives::Bytes::from_static(&[0xc4, 0xc0, 0xc0, 0xc0, 0xc0]),
        };
        let mut wire = Vec::new();
        block_on(BlockPushCodec.write_request(&block_push_protocol(), &mut wire, chunk.clone()))
            .expect("write");
        let back = block_on(BlockPushCodec.read_request(&block_push_protocol(), &mut wire.as_slice()))
            .expect("read");
        assert_eq!(back.fork_digest, chunk.fork_digest);
        assert_eq!(back.rlp, chunk.rlp);
    }

    #[test]
    fn an_acknowledgement_round_trips() {
        let mut wire = Vec::new();
        block_on(BlockPushCodec.write_response(&block_push_protocol(), &mut wire, RESPONSE_CODE_SUCCESS))
            .expect("write");
        let code = block_on(BlockPushCodec.read_response(&block_push_protocol(), &mut wire.as_slice()))
            .expect("read");
        assert_eq!(code, RESPONSE_CODE_SUCCESS);
    }
}

/// Serving and requesting.
pub fn block_by_hash_behaviour() -> BlockByHashBehaviour {
    request_response::Behaviour::with_codec(
        BlockByHashCodec,
        [(block_by_hash_protocol(), request_response::ProtocolSupport::Full)],
        request_response::Config::default(),
    )
}

#[cfg(test)]
mod block_by_hash_tests {
    use super::*;
    use crate::status::unframe_payload;
    use futures::executor::block_on;
    use libp2p::request_response::Codec as _;

    #[test]
    fn a_served_block_is_status_digest_and_one_framed_chunk() {
        let chunk = BlockChunk {
            fork_digest: [0x11, 0x24, 0x89, 0xf0],
            rlp: alloy_primitives::Bytes::from_static(&[0xc4, 0xc0, 0xc0, 0xc0, 0xc0]),
        };
        let bytes = encode_block_reply(&Ok(chunk.clone())).unwrap();
        assert_eq!(bytes[0], RESPONSE_CODE_SUCCESS);
        assert_eq!(&bytes[1..5], &chunk.fork_digest);
        assert_eq!(unframe_payload(&bytes[5..]).unwrap(), chunk.rlp);

        // And it reads back through the codec, as the Go requester reads it.
        let mut codec = BlockByHashCodec;
        let proto = block_by_hash_protocol();
        let reply = block_on(codec.read_response(&proto, &mut futures::io::Cursor::new(bytes))).unwrap();
        assert_eq!(reply, Ok(chunk));
    }

    #[test]
    fn a_missing_block_is_resource_unavailable_with_a_framed_message() {
        let bytes = encode_block_by_hash_reply(&Err("block not found".into())).unwrap();
        assert_eq!(bytes[0], 0x03, "the standard's by-hash miss code");
        assert_eq!(bytes[0], RESPONSE_CODE_RESOURCE_UNAVAILABLE);
        assert_eq!(unframe_payload(&bytes[1..]).unwrap(), b"block not found");
        let mut codec = BlockByHashCodec;
        let proto = block_by_hash_protocol();
        let reply = block_on(codec.read_response(&proto, &mut futures::io::Cursor::new(bytes))).unwrap();
        assert_eq!(reply, Err("code 3: block not found".into()));
        // What the server writes for a miss is the same bytes.
        let mut wire = Vec::new();
        block_on(codec.write_response(&proto, &mut wire, Err("block not found".into()))).unwrap();
        assert_eq!(wire[0], RESPONSE_CODE_RESOURCE_UNAVAILABLE);
    }

    #[test]
    fn the_request_is_the_bare_hash() {
        let mut codec = BlockByHashCodec;
        let proto = block_by_hash_protocol();
        let hash = B256::repeat_byte(0xAB);
        let mut wire = Vec::new();
        block_on(codec.write_request(&proto, &mut wire, hash)).unwrap();
        assert_eq!(wire, hash.as_slice());
        let back = block_on(codec.read_request(&proto, &mut futures::io::Cursor::new(wire))).unwrap();
        assert_eq!(back, hash);
    }
}

/// gov5's range sync (`internal/sync/rpc_blocks_by_range.go`), which is how
/// a member that starts behind catches up: `BodiesByRangeRequest {start,
/// count, step}` as SSZ in one framed chunk, answered with the blocks in
/// order, each as a `block_by_hash`-style chunk, the stream closing after the
/// last. Only `bodies_by_range` is registered on the Go side; there is no
/// headers-by-range handler to match.
pub const BODIES_BY_RANGE_PROTOCOL: &str = "/rpc/bodies_by_range/1/ssz_snappy";

/// The protocol as libp2p names it.
pub fn bodies_by_range_protocol() -> StreamProtocol {
    StreamProtocol::new(BODIES_BY_RANGE_PROTOCOL)
}

/// gov5's `maxRequestBlocks`: the most blocks one range request may name.
pub const MAX_RANGE_BLOCKS: u64 = 1024;

/// The most bytes of block RLP this node buffers from one range reply.
/// Reading stops there and the blocks so far are the reply: a range pull
/// asks again from where it got to, so a reply cut short is a shorter
/// window, not an error. A server holding to [`MAX_RANGE_REPLY_BYTES`]
/// stays under it.
pub const MAX_RANGE_READ_BYTES: usize = 128 << 20;

/// The most bytes of block RLP this node serves in one range reply (at
/// least one block is always served). No more than [`MAX_RANGE_READ_BYTES`],
/// so a reply this node serves is read whole by another.
pub const MAX_RANGE_REPLY_BYTES: usize = MAX_RANGE_READ_BYTES;

/// A range of blocks by number.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RangeRequest {
    /// First block number.
    pub start: u64,
    /// How many.
    pub count: u64,
    /// Stride; gov5 serves every request as stride 1.
    pub step: u64,
}

/// SSZ size of the request: offset, count, step, then the 32-byte start.
pub const RANGE_REQUEST_SSZ_LEN: usize = 4 + 8 + 8 + 32;

impl RangeRequest {
    /// gov5's SSZ: a container of `{StartBlockNumber: H256, Count: u64, Step:
    /// u64}` where the H256 is variable-size (an offset in the fixed part),
    /// and encoded as gov5 encodes a number in an H256 — four little-endian
    /// words of the big-endian value.
    pub fn to_ssz(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(RANGE_REQUEST_SSZ_LEN);
        out.extend_from_slice(&20u32.to_le_bytes());
        out.extend_from_slice(&self.count.to_le_bytes());
        out.extend_from_slice(&self.step.to_le_bytes());
        let start = B256::from(alloy_primitives::U256::from(self.start));
        out.extend_from_slice(&encode_h256(&start));
        out
    }

    /// The inverse.
    pub fn from_ssz(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() != RANGE_REQUEST_SSZ_LEN {
            return Err(format!("range request is {} bytes, want {RANGE_REQUEST_SSZ_LEN}", bytes.len()));
        }
        let offset = u32::from_le_bytes(bytes[0..4].try_into().expect("4 bytes"));
        if offset != 20 {
            return Err(format!("range request start offset {offset}, want 20"));
        }
        let count = u64::from_le_bytes(bytes[4..12].try_into().expect("8 bytes"));
        let step = u64::from_le_bytes(bytes[12..20].try_into().expect("8 bytes"));
        let start = decode_h256(&bytes[20..52]);
        if start.as_slice()[..24].iter().any(|b| *b != 0) {
            return Err("range request start does not fit a block number".into());
        }
        let start = u64::from_be_bytes(start.as_slice()[24..32].try_into().expect("8 bytes"));
        Ok(Self { start, count, step })
    }
}

/// What a range request comes back with: the blocks served, in order, or the
/// peer's error.
///
/// A reply that ends early after at least one block -- an error chunk, a
/// stream cut mid-chunk, or [`RANGE_REQUEST_TIMEOUT`] passing -- is the
/// blocks received so far, as `Ok`: a short reply, which the requester asks
/// on from (sync standard §4.3, gov5 `c1d25e7a`). Only a reply that fails
/// before its first block is an error.
pub type RangeReply = Result<Vec<BlockChunk>, String>;

/// The whole-request deadline of a `bodies_by_range/1` request (sync
/// standard §6.2: 30 s for v1 ranges; libp2p's default was 10 s, which a
/// 128 MiB reply misses below 13 MB/s). The codec stops reading when it
/// passes and keeps the blocks received so far.
pub const RANGE_REQUEST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// libp2p's own timer on a range stream, past [`RANGE_REQUEST_TIMEOUT`]: the
/// codec ends a slow reply with its prefix before libp2p drops the stream and
/// the prefix with it. It still bounds a stream that never gets as far as
/// reading, and the serving side.
pub const RANGE_STREAM_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(32);

/// The codec.
///
/// libp2p clones it for each stream, so `sent_at` is the stream's own.
#[derive(Debug, Clone, Default)]
pub struct BodiesByRangeCodec {
    /// How long a reply is read for, counted from when its request was
    /// written. `None` reads until the stream ends (no timer, so no tokio
    /// runtime needed).
    read_deadline: Option<std::time::Duration>,
    /// When this stream's request was written.
    sent_at: Option<tokio::time::Instant>,
}

impl BodiesByRangeCodec {
    /// A codec that stops reading a reply `deadline` after writing its
    /// request, keeping the blocks received by then.
    pub const fn with_read_deadline(deadline: std::time::Duration) -> Self {
        Self { read_deadline: Some(deadline), sent_at: None }
    }
}

/// One step of reading a range reply.
enum RangeChunk {
    /// A block chunk.
    Block(BlockChunk),
    /// An error chunk: its code and message.
    Refused(String),
    /// The stream closed between chunks.
    End,
}

/// Reads the next chunk of a range reply.
async fn read_range_chunk<T>(io: &mut T) -> io::Result<RangeChunk>
where
    T: AsyncRead + Unpin + Send,
{
    let mut code = [0u8; 1];
    if io.read(&mut code).await? == 0 {
        // The stream closing is how gov5 ends a range.
        return Ok(RangeChunk::End);
    }
    if code[0] != RESPONSE_CODE_SUCCESS {
        let message = read_framed(io).await.unwrap_or_default();
        return Ok(RangeChunk::Refused(format!("code {}: {}", code[0], String::from_utf8_lossy(&message))));
    }
    let mut fork_digest = [0u8; 4];
    io.read_exact(&mut fork_digest).await?;
    let rlp = read_framed_limit(io, block_wire_bytes(crate::config::max_block_chunk()), crate::config::max_block_chunk()).await?;
    Ok(RangeChunk::Block(BlockChunk { fork_digest, rlp: rlp.into() }))
}

impl request_response::Codec for BodiesByRangeCodec {
    type Protocol = StreamProtocol;
    type Request = RangeRequest;
    type Response = RangeReply;

    async fn read_request<T>(&mut self, _: &Self::Protocol, io: &mut T) -> io::Result<Self::Request>
    where
        T: AsyncRead + Unpin + Send,
    {
        let ssz = read_framed(io).await?;
        RangeRequest::from_ssz(&ssz).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }

    async fn read_response<T>(&mut self, _: &Self::Protocol, io: &mut T) -> io::Result<Self::Response>
    where
        T: AsyncRead + Unpin + Send,
    {
        let deadline = self.read_deadline.map(|after| self.sent_at.unwrap_or_else(tokio::time::Instant::now) + after);
        let mut chunks: Vec<BlockChunk> = Vec::new();
        let mut buffered = 0usize;
        loop {
            if buffered >= MAX_RANGE_READ_BYTES {
                // Enough held for one reply; the rest is asked for again.
                return Ok(Ok(chunks));
            }
            let next = match deadline {
                Some(at) => tokio::time::timeout_at(at, read_range_chunk(io)).await.unwrap_or_else(|_| {
                    Err(io::Error::new(io::ErrorKind::TimedOut, "range reply timed out"))
                }),
                None => read_range_chunk(io).await,
            };
            // After a prefix, an error chunk, a cut stream or the deadline
            // ends the reply short: the blocks received are valid and the
            // requester asks on from after them (sync standard §4.3, W3).
            // Before the first block they are the failure they always were.
            match next {
                Ok(RangeChunk::End) => return Ok(Ok(chunks)),
                Ok(RangeChunk::Block(chunk)) => {
                    buffered = buffered.saturating_add(chunk.rlp.len());
                    chunks.push(chunk);
                    if chunks.len() as u64 > MAX_RANGE_BLOCKS {
                        // A protocol violation, not an early end: no prefix.
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "peer served more blocks than a range allows",
                        ));
                    }
                }
                Ok(RangeChunk::Refused(message)) if chunks.is_empty() => return Ok(Err(message)),
                Ok(RangeChunk::Refused(message)) => {
                    tracing::debug!(target: "n42.h2.net", blocks = chunks.len(), message, "range reply ended in an error chunk; keeping the blocks received");
                    return Ok(Ok(chunks));
                }
                Err(err) if chunks.is_empty() => return Err(err),
                Err(err) => {
                    tracing::debug!(target: "n42.h2.net", blocks = chunks.len(), %err, "range reply cut short; keeping the blocks received");
                    return Ok(Ok(chunks));
                }
            }
        }
    }

    async fn write_request<T>(
        &mut self,
        _: &Self::Protocol,
        io: &mut T,
        request: Self::Request,
    ) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        if self.read_deadline.is_some() {
            self.sent_at = Some(tokio::time::Instant::now());
        }
        let framed = frame_payload(&request.to_ssz()).map_err(to_io)?;
        io.write_all(&framed).await?;
        io.close().await
    }

    async fn write_response<T>(
        &mut self,
        _: &Self::Protocol,
        io: &mut T,
        reply: Self::Response,
    ) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        match reply {
            Ok(chunks) => {
                for chunk in chunks {
                    io.write_all(&encode_block_reply(&Ok(chunk)).map_err(to_io)?).await?;
                }
            }
            Err(message) => {
                io.write_all(&encode_block_reply(&Err(message)).map_err(to_io)?).await?;
            }
        }
        io.close().await
    }
}

/// The request-response behaviour for the protocol.
pub type BodiesByRangeBehaviour = request_response::Behaviour<BodiesByRangeCodec>;

/// Serving and requesting. A request is read for [`RANGE_REQUEST_TIMEOUT`]
/// and keeps what came by then; libp2p's timer is [`RANGE_STREAM_TIMEOUT`].
/// The other protocols keep libp2p's 10 s (sync standard §6.2: 10 s for
/// everything but ranges and state).
pub fn bodies_by_range_behaviour() -> BodiesByRangeBehaviour {
    request_response::Behaviour::with_codec(
        BodiesByRangeCodec::with_read_deadline(RANGE_REQUEST_TIMEOUT),
        [(bodies_by_range_protocol(), request_response::ProtocolSupport::Full)],
        request_response::Config::default().with_request_timeout(RANGE_STREAM_TIMEOUT),
    )
}

#[cfg(test)]
mod bodies_by_range_tests {
    use super::*;
    use futures::executor::block_on;
    use libp2p::request_response::Codec as _;

    #[test]
    fn the_request_is_gov5s_ssz_container() {
        let request = RangeRequest { start: 7, count: 64, step: 1 };
        let ssz = request.to_ssz();
        assert_eq!(ssz.len(), RANGE_REQUEST_SSZ_LEN);
        assert_eq!(&ssz[0..4], &20u32.to_le_bytes());
        assert_eq!(&ssz[4..12], &64u64.to_le_bytes());
        assert_eq!(&ssz[12..20], &1u64.to_le_bytes());
        // A number in an H256: the low word carries it, little-endian, in
        // the last of the four words.
        assert_eq!(&ssz[20..44], &[0u8; 24]);
        assert_eq!(&ssz[44..52], &7u64.to_le_bytes());
        assert_eq!(RangeRequest::from_ssz(&ssz).unwrap(), request);
    }

    #[test]
    fn a_range_reply_is_chunks_until_the_stream_closes() {
        let chunks = vec![
            BlockChunk { fork_digest: [1, 2, 3, 4], rlp: alloy_primitives::Bytes::from_static(&[0xc4, 0xc0, 0xc0, 0xc0, 0xc0]) },
            BlockChunk { fork_digest: [1, 2, 3, 4], rlp: vec![0xc4, 0xc0, 0xc0, 0xc0, 0xc1].into() },
        ];
        let mut codec = BodiesByRangeCodec::default();
        let proto = bodies_by_range_protocol();
        let mut wire = Vec::new();
        block_on(codec.write_response(&proto, &mut wire, Ok(chunks.clone()))).unwrap();
        let back = block_on(codec.read_response(&proto, &mut futures::io::Cursor::new(wire))).unwrap();
        assert_eq!(back, Ok(chunks));

        let mut empty = Vec::new();
        block_on(codec.write_response(&proto, &mut empty, Ok(vec![]))).unwrap();
        assert!(empty.is_empty());
        let none = block_on(codec.read_response(&proto, &mut futures::io::Cursor::new(empty))).unwrap();
        assert_eq!(none, Ok(vec![]));

        let mut refused = Vec::new();
        block_on(codec.write_response(&proto, &mut refused, Err("no".into()))).unwrap();
        let err = block_on(codec.read_response(&proto, &mut futures::io::Cursor::new(refused))).unwrap();
        assert_eq!(err, Err("code 2: no".into()));
    }

    #[test]
    fn the_request_round_trips_through_the_codec() {
        let mut codec = BodiesByRangeCodec::default();
        let proto = bodies_by_range_protocol();
        let request = RangeRequest { start: 100, count: 3, step: 1 };
        let mut wire = Vec::new();
        block_on(codec.write_request(&proto, &mut wire, request)).unwrap();
        let back = block_on(codec.read_request(&proto, &mut futures::io::Cursor::new(wire))).unwrap();
        assert_eq!(back, request);
    }

    fn two_blocks() -> Vec<BlockChunk> {
        vec![
            BlockChunk { fork_digest: [1, 2, 3, 4], rlp: vec![0xc4, 0xc0, 0xc0, 0xc0, 0xc0].into() },
            BlockChunk { fork_digest: [1, 2, 3, 4], rlp: vec![0xc4, 0xc0, 0xc0, 0xc0, 0xc1].into() },
        ]
    }

    /// The wire of `blocks` as a server writes them, without closing.
    fn blocks_wire(blocks: &[BlockChunk]) -> Vec<u8> {
        blocks.iter().flat_map(|chunk| encode_block_reply(&Ok(chunk.clone())).unwrap()).collect()
    }

    /// A stream that never yields another byte (a server that stalls).
    struct Stalled;

    impl AsyncRead for Stalled {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            _: &mut [u8],
        ) -> std::task::Poll<io::Result<usize>> {
            std::task::Poll::Pending
        }
    }

    /// gov5 main and n42-26 servers end a range past their stored chain
    /// with an error chunk after the blocks they had (spec B2): the blocks
    /// are kept as a short reply.
    #[test]
    fn an_error_chunk_after_a_prefix_keeps_the_prefix() {
        let blocks = two_blocks();
        let mut wire = blocks_wire(&blocks);
        wire.extend(encode_block_reply(&Err("invalid block number".into())).unwrap());
        let mut codec = BodiesByRangeCodec::default();
        let back = block_on(codec.read_response(&bodies_by_range_protocol(), &mut futures::io::Cursor::new(wire)));
        assert_eq!(back.unwrap(), Ok(blocks));
    }

    #[test]
    fn a_stream_cut_after_a_prefix_keeps_the_prefix() {
        let blocks = two_blocks();
        let whole = blocks_wire(&blocks);
        let first = blocks_wire(&blocks[..1]).len();
        let proto = bodies_by_range_protocol();
        // Cut inside the second chunk's frame, and right after its code byte.
        for cut in [whole.len() - 2, first + 1, first + 3] {
            let mut codec = BodiesByRangeCodec::default();
            let back = block_on(codec.read_response(&proto, &mut futures::io::Cursor::new(whole[..cut].to_vec())));
            assert_eq!(back.unwrap(), Ok(blocks[..1].to_vec()), "cut at {cut}");
        }
    }

    #[tokio::test]
    async fn a_reply_still_running_at_the_deadline_keeps_the_prefix() {
        let blocks = two_blocks();
        let proto = bodies_by_range_protocol();
        let mut codec = BodiesByRangeCodec::with_read_deadline(std::time::Duration::from_millis(50));
        block_on(codec.write_request(&proto, &mut Vec::new(), RangeRequest { start: 1, count: 5, step: 1 })).unwrap();
        let mut io = futures::io::Cursor::new(blocks_wire(&blocks)).chain(Stalled);
        let back = codec.read_response(&proto, &mut io).await;
        assert_eq!(back.unwrap(), Ok(blocks));
    }

    /// Before the first block nothing changes: an error chunk is the
    /// peer's refusal, a cut stream or a timeout an I/O error.
    #[tokio::test]
    async fn a_reply_that_fails_before_its_first_block_is_still_a_failure() {
        let proto = bodies_by_range_protocol();
        let refused = encode_block_reply(&Err("invalid block number".into())).unwrap();
        let mut codec = BodiesByRangeCodec::with_read_deadline(std::time::Duration::from_secs(5));
        let back = codec.read_response(&proto, &mut futures::io::Cursor::new(refused)).await;
        assert_eq!(back.unwrap(), Err("code 2: invalid block number".into()));

        let cut = blocks_wire(&two_blocks()[..1]);
        let back = codec.read_response(&proto, &mut futures::io::Cursor::new(cut[..cut.len() - 1].to_vec())).await;
        assert!(back.is_err(), "a first block cut short is no reply");

        let mut codec = BodiesByRangeCodec::with_read_deadline(std::time::Duration::from_millis(50));
        let back = codec.read_response(&proto, &mut Stalled).await;
        assert_eq!(back.unwrap_err().kind(), io::ErrorKind::TimedOut);
    }

    #[test]
    fn more_blocks_than_a_range_allows_is_still_refused_whole() {
        let one = blocks_wire(&two_blocks()[..1]);
        let wire: Vec<u8> = one.iter().copied().cycle().take(one.len() * (MAX_RANGE_BLOCKS as usize + 1)).collect();
        let mut codec = BodiesByRangeCodec::default();
        let back = block_on(codec.read_response(&bodies_by_range_protocol(), &mut futures::io::Cursor::new(wire)));
        assert_eq!(back.unwrap_err().kind(), io::ErrorKind::InvalidData);
    }

    /// Sync standard §6.2: a v1 range request has 30 s; libp2p's timer
    /// runs past it so the codec's deadline, which keeps the prefix, fires
    /// first.
    #[test]
    fn a_range_request_has_thirty_seconds() {
        assert_eq!(RANGE_REQUEST_TIMEOUT, std::time::Duration::from_secs(30));
        assert!(RANGE_STREAM_TIMEOUT > RANGE_REQUEST_TIMEOUT);
        assert_eq!(BodiesByRangeCodec::with_read_deadline(RANGE_REQUEST_TIMEOUT).read_deadline, Some(RANGE_REQUEST_TIMEOUT));
    }
}

/// Votes sent straight to the view's leader (`N42_VOTE_TRANSPORT=direct` or
/// `both`), beside -- or instead of -- the gossip topic.
///
/// A vote is addressed to one validator, but v4 has no direct channel, so
/// it is published to the whole mesh and every member receives (and the
/// mesh forwards) N-1 votes it ignores. This protocol carries a vote over
/// one stream to the one member that counts it. The payload is the vote's
/// gossip bytes, unchanged (the native-topic encoding or the v4 envelope), so
/// the receiver decodes it with the decoder it already uses; what a vote
/// attests is untouched. A peer that does not speak the protocol -- every
/// gov5 member -- fails the request and is reached by gossip as before; a
/// mixed fleet runs `gossip` or `both`.
///
/// The leader is found by a `Hello` each side sends on connect: the
/// validator index and a BLS signature, by that validator's consensus key,
/// over [`vote_hello_message`] (the chain's genesis hash and the sender's
/// libp2p peer id, which the Noise handshake authenticates). A hello that
/// does not verify names no one.
///
/// Wire: `tag (1) || length (4, big endian) || body`; tag 1 `Hello` (body:
/// index, 4 bytes big endian, then the 96-byte signature), tag 2 a native
/// gossip message, tag 3 a v4 gossip envelope. The response is one code byte.
pub const VOTE_PROTOCOL: &str = "/n42/vote/1";

/// The protocol as libp2p names it.
pub fn vote_protocol() -> StreamProtocol {
    StreamProtocol::new(VOTE_PROTOCOL)
}

/// Largest body accepted: a vote is ~200 bytes, a hello 100.
pub const MAX_VOTE_BODY: usize = 64 * 1024;

const VOTE_TAG_HELLO: u8 = 1;
const VOTE_TAG_NATIVE: u8 = 2;
const VOTE_TAG_ENVELOPE: u8 = 3;

/// What travels on [`VOTE_PROTOCOL`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VoteRequest {
    /// "I am validator `index`": signed by its consensus key over
    /// [`vote_hello_message`].
    Hello {
        /// The sender's validator index.
        index: u32,
        /// The BLS signature, compressed.
        signature: [u8; 96],
    },
    /// A vote as the native consensus topic carries it.
    Native(Vec<u8>),
    /// A vote as the v4 topic carries it (a chain-bound envelope).
    Envelope(Vec<u8>),
}

/// The bytes a [`VoteRequest::Hello`] signs.
pub fn vote_hello_message(genesis_hash: B256, peer_id: &libp2p::PeerId) -> Vec<u8> {
    let peer = peer_id.to_bytes();
    let mut message = Vec::with_capacity(16 + 32 + peer.len());
    message.extend_from_slice(b"n42/vote-hello/1");
    message.extend_from_slice(genesis_hash.as_slice());
    message.extend_from_slice(&peer);
    message
}

/// Encodes a request body as it goes on the wire.
pub fn encode_vote_request(request: &VoteRequest) -> Vec<u8> {
    let (tag, body): (u8, std::borrow::Cow<'_, [u8]>) = match request {
        VoteRequest::Hello { index, signature } => {
            let mut body = Vec::with_capacity(100);
            body.extend_from_slice(&index.to_be_bytes());
            body.extend_from_slice(signature);
            (VOTE_TAG_HELLO, body.into())
        }
        VoteRequest::Native(bytes) => (VOTE_TAG_NATIVE, bytes.as_slice().into()),
        VoteRequest::Envelope(bytes) => (VOTE_TAG_ENVELOPE, bytes.as_slice().into()),
    };
    let mut out = Vec::with_capacity(5 + body.len());
    out.push(tag);
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    out.extend_from_slice(&body);
    out
}

/// Decodes a request from its tag and body.
pub fn decode_vote_request(tag: u8, body: Vec<u8>) -> io::Result<VoteRequest> {
    match tag {
        VOTE_TAG_HELLO => {
            if body.len() != 100 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "vote hello is 100 bytes"));
            }
            let mut index = [0u8; 4];
            index.copy_from_slice(&body[..4]);
            let mut signature = [0u8; 96];
            signature.copy_from_slice(&body[4..]);
            Ok(VoteRequest::Hello {
                index: u32::from_be_bytes(index),
                signature,
            })
        }
        VOTE_TAG_NATIVE => Ok(VoteRequest::Native(body)),
        VOTE_TAG_ENVELOPE => Ok(VoteRequest::Envelope(body)),
        _ => Err(io::Error::new(io::ErrorKind::InvalidData, "unknown vote request tag")),
    }
}

/// Codec for [`VOTE_PROTOCOL`].
#[derive(Debug, Clone, Default)]
pub struct VoteCodec;

impl request_response::Codec for VoteCodec {
    type Protocol = StreamProtocol;
    type Request = VoteRequest;
    type Response = u8;

    async fn read_request<T>(&mut self, _: &Self::Protocol, io: &mut T) -> io::Result<Self::Request>
    where
        T: AsyncRead + Unpin + Send,
    {
        let mut head = [0u8; 5];
        io.read_exact(&mut head).await?;
        let len = u32::from_be_bytes([head[1], head[2], head[3], head[4]]) as usize;
        if len > MAX_VOTE_BODY {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "vote request too large"));
        }
        let mut body = vec![0u8; len];
        io.read_exact(&mut body).await?;
        decode_vote_request(head[0], body)
    }

    async fn read_response<T>(&mut self, _: &Self::Protocol, io: &mut T) -> io::Result<Self::Response>
    where
        T: AsyncRead + Unpin + Send,
    {
        let mut code = [0u8; 1];
        io.read_exact(&mut code).await?;
        Ok(code[0])
    }

    async fn write_request<T>(&mut self, _: &Self::Protocol, io: &mut T, request: Self::Request) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        io.write_all(&encode_vote_request(&request)).await?;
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

/// The behaviour for [`VOTE_PROTOCOL`].
pub type VoteBehaviour = request_response::Behaviour<VoteCodec>;

/// Sending and accepting direct votes.
pub fn vote_behaviour() -> VoteBehaviour {
    request_response::Behaviour::with_codec(
        VoteCodec,
        [(vote_protocol(), request_response::ProtocolSupport::Full)],
        request_response::Config::default(),
    )
}

#[cfg(test)]
mod vote_protocol_tests {
    use super::*;
    use futures::executor::block_on;
    use libp2p::request_response::Codec as _;

    #[test]
    fn the_protocol_id_is_pinned() {
        assert_eq!(VOTE_PROTOCOL, "/n42/vote/1");
        assert_eq!(vote_protocol().as_ref(), "/n42/vote/1");
    }

    /// Fixtures: the exact bytes of each request kind.
    #[test]
    fn requests_encode_to_the_fixture_bytes_and_back() {
        let native = VoteRequest::Native(vec![0xde, 0xad, 0xbe, 0xef]);
        assert_eq!(hex::encode(encode_vote_request(&native)), "0200000004deadbeef");
        let envelope = VoteRequest::Envelope(vec![0x01]);
        assert_eq!(hex::encode(encode_vote_request(&envelope)), "030000000101");
        let hello = VoteRequest::Hello { index: 98, signature: [0xab; 96] };
        let expected = format!("0100000064{}{}", "00000062", "ab".repeat(96));
        assert_eq!(hex::encode(encode_vote_request(&hello)), expected);

        for request in [native, envelope, hello] {
            let mut wire = Vec::new();
            block_on(VoteCodec.write_request(&vote_protocol(), &mut wire, request.clone())).expect("write");
            assert_eq!(wire, encode_vote_request(&request));
            let back = block_on(VoteCodec.read_request(&vote_protocol(), &mut wire.as_slice())).expect("read");
            assert_eq!(back, request);
        }
    }

    #[test]
    fn malformed_requests_are_refused() {
        assert!(decode_vote_request(9, vec![]).is_err(), "unknown tag");
        assert!(decode_vote_request(1, vec![0; 99]).is_err(), "short hello");
        let mut wire = vec![2u8];
        wire.extend_from_slice(&((MAX_VOTE_BODY as u32) + 1).to_be_bytes());
        assert!(block_on(VoteCodec.read_request(&vote_protocol(), &mut wire.as_slice())).is_err(), "too large");
    }

    #[test]
    fn the_hello_message_binds_the_chain_and_the_peer() {
        let random_peer = || libp2p::identity::Keypair::generate_ed25519().public().to_peer_id();
        let peer = random_peer();
        let a = vote_hello_message(B256::repeat_byte(1), &peer);
        let b = vote_hello_message(B256::repeat_byte(2), &peer);
        let c = vote_hello_message(B256::repeat_byte(1), &random_peer());
        assert!(a.starts_with(b"n42/vote-hello/1"));
        assert_ne!(a, b);
        assert_ne!(a, c);
    }
}

// ---------------------------------------------------------------------------
// AM42 transport: `/rpc/consensus_msg/1/ssz_snappy`
// ---------------------------------------------------------------------------

/// AM42's direct path for consensus messages (mixed production standard,
/// "AM42 transport"): a member backing off re-sends its last Timeout to each
/// member at least once per base timeout, which gossip refuses as a duplicate
/// of a message it already published. Request: one v4 envelope, byte for byte
/// as published on the consensus topic, framed as the status request is.
/// Response: one result byte ([`CONSENSUS_MSG_TAKEN`],
/// [`CONSENSUS_MSG_INVALID`], [`CONSENSUS_MSG_RATE_LIMITED`]). Optional per
/// peer: gossip stays the primary path, and a peer that does not speak it
/// (gov5 today) is simply not reached this way.
pub const CONSENSUS_MSG_PROTOCOL: &str = "/rpc/consensus_msg/1/ssz_snappy";

/// Taken, or ignored (a duplicate, a stale view, seen through gossip).
pub const CONSENSUS_MSG_TAKEN: u8 = 0;
/// The envelope did not decode or failed the AM36 validation.
pub const CONSENSUS_MSG_INVALID: u8 = 1;
/// Over the per-peer, per-type, per-view rate.
pub const CONSENSUS_MSG_RATE_LIMITED: u8 = 2;

/// The window of the rate limit: `baseTimeout / 2` on the Profile-1 geneses
/// (24 s base).
pub const CONSENSUS_MSG_WINDOW: std::time::Duration = std::time::Duration::from_secs(12);

/// The protocol as libp2p names it.
pub fn consensus_msg_protocol() -> StreamProtocol {
    StreamProtocol::new(CONSENSUS_MSG_PROTOCOL)
}

/// The request bytes of `envelope_bytes` (the v4 gossip encoding): an
/// unsigned-varint length, then the snappy framed stream.
pub fn frame_consensus_msg(envelope_bytes: &[u8]) -> Result<Vec<u8>, crate::status::StatusError> {
    frame_payload(envelope_bytes)
}

/// Codec for [`CONSENSUS_MSG_PROTOCOL`]: envelope bytes out, a result byte back.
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
        let max = n42_h2_wire::h2_wire::MAX_CONSENSUS_MSG;
        read_framed_limit(io, block_wire_bytes(max as u64), max as u64).await
    }

    async fn read_response<T>(&mut self, _: &Self::Protocol, io: &mut T) -> io::Result<Self::Response>
    where
        T: AsyncRead + Unpin + Send,
    {
        let mut code = [0u8; 1];
        io.read_exact(&mut code).await?;
        Ok(code[0])
    }

    async fn write_request<T>(&mut self, _: &Self::Protocol, io: &mut T, bytes: Self::Request) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        io.write_all(&frame_consensus_msg(&bytes).map_err(to_io)?).await?;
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

/// The behaviour for [`CONSENSUS_MSG_PROTOCOL`].
pub type ConsensusMsgBehaviour = request_response::Behaviour<ConsensusMsgCodec>;

/// Sending and receiving.
pub fn consensus_msg_behaviour() -> ConsensusMsgBehaviour {
    request_response::Behaviour::with_codec(
        ConsensusMsgCodec,
        [(consensus_msg_protocol(), request_response::ProtocolSupport::Full)],
        request_response::Config::default(),
    )
}

/// The verdict on v4 consensus-topic bytes, shared by the gossip path and
/// [`CONSENSUS_MSG_PROTOCOL`] so both judge the same bytes alike: the v4
/// decoder (chain identity included), then AM36's consensus checks when
/// profile 1 is on. Without profile 1 a message that decodes is accepted, as
/// the gossip path hands every decoded envelope up.
pub fn v4_consensus_verdict(
    identity: n42_h2_primitives::consensus::H2V4ChainIdentity,
    profile1: Option<&crate::validate::Profile1Gossip>,
    data: &[u8],
) -> (crate::validate::GossipVerdict, Option<n42_h2_wire::H2V4Envelope>) {
    use crate::validate::GossipVerdict;
    match n42_h2_wire::h2_v4::decode_gossip(data, identity) {
        Ok(envelope) => {
            let verdict = profile1.map_or(GossipVerdict::Accept, |p| p.consensus_verdict(&envelope.message));
            (verdict, Some(envelope))
        }
        Err(err) => match profile1 {
            Some(_) => (crate::validate::envelope_error_verdict(&err), None),
            None => (GossipVerdict::Reject(format!("envelope: {err}")), None),
        },
    }
}

/// The receiving side of [`CONSENSUS_MSG_PROTOCOL`]: the rate limit (one
/// message per peer, per type, per view within [`CONSENSUS_MSG_WINDOW`]) and
/// the seen cache it shares with the gossip path (keyed by gov5's message id
/// on the v4 topic). The clock is the caller's, so a test can move it.
#[derive(Debug)]
pub struct ConsensusMsgInbox {
    window: std::time::Duration,
    /// When each (peer, kind, view) last took a slot.
    slots: std::collections::HashMap<(libp2p::PeerId, u8, u64), std::time::Instant>,
    seen: std::collections::HashSet<[u8; crate::message_id::MESSAGE_ID_LEN]>,
    seen_order: std::collections::VecDeque<[u8; crate::message_id::MESSAGE_ID_LEN]>,
}

/// Message ids remembered by [`ConsensusMsgInbox`]; far more than a few
/// views' consensus traffic.
const CONSENSUS_SEEN_IDS: usize = 8192;

/// Rate-limit slots kept before old ones are swept.
const CONSENSUS_MSG_SLOTS: usize = 4096;

impl Default for ConsensusMsgInbox {
    fn default() -> Self {
        Self::new(CONSENSUS_MSG_WINDOW)
    }
}

impl ConsensusMsgInbox {
    /// An inbox whose rate-limit window is `window` (`baseTimeout / 2`).
    pub fn new(window: std::time::Duration) -> Self {
        Self {
            window,
            slots: std::collections::HashMap::new(),
            seen: std::collections::HashSet::new(),
            seen_order: std::collections::VecDeque::new(),
        }
    }

    /// Records a consensus-topic message id (the gossip path does, for every
    /// message it hands up); returns whether it was new.
    pub fn note_seen(&mut self, id: [u8; crate::message_id::MESSAGE_ID_LEN]) -> bool {
        if !self.seen.insert(id) {
            return false;
        }
        self.seen_order.push_back(id);
        while self.seen_order.len() > CONSENSUS_SEEN_IDS {
            if let Some(oldest) = self.seen_order.pop_front() {
                self.seen.remove(&oldest);
            }
        }
        true
    }

    /// Judges one request: the result byte, and the envelope to hand up as a
    /// gossip message would be (`None` for a duplicate, a rate-limited or an
    /// invalid request). Order: decode, the rate limit (a decoded message's
    /// type and view; excess is dropped unvalidated), the seen cache, AM36.
    pub fn take(
        &mut self,
        peer: libp2p::PeerId,
        data: &[u8],
        now: std::time::Instant,
        identity: n42_h2_primitives::consensus::H2V4ChainIdentity,
        profile1: Option<&crate::validate::Profile1Gossip>,
    ) -> (u8, Option<n42_h2_wire::H2V4Envelope>) {
        use crate::validate::GossipVerdict;
        let (verdict, envelope) = v4_consensus_verdict(identity, profile1, data);
        let Some(envelope) = envelope else {
            return match verdict {
                GossipVerdict::Reject(_) => (CONSENSUS_MSG_INVALID, None),
                _ => (CONSENSUS_MSG_TAKEN, None),
            };
        };
        let key = (peer, envelope.message.kind() as u8, crate::validate::message_view(&envelope.message));
        if self.slots.get(&key).is_some_and(|at| now.saturating_duration_since(*at) < self.window) {
            return (CONSENSUS_MSG_RATE_LIMITED, None);
        }
        if self.slots.len() >= CONSENSUS_MSG_SLOTS {
            let window = self.window;
            self.slots.retain(|_, at| now.saturating_duration_since(*at) < window);
        }
        self.slots.insert(key, now);
        let id = crate::message_id::gov5_message_id_parts(identity.genesis_hash, crate::topic::H2_V4_TOPIC, data);
        if self.seen.contains(&id) {
            return (CONSENSUS_MSG_TAKEN, None);
        }
        match verdict {
            GossipVerdict::Reject(_) => (CONSENSUS_MSG_INVALID, None),
            // Taken; an ignored (stale) one still reaches the engine's late
            // checks, as on the gossip path.
            GossipVerdict::Accept | GossipVerdict::Ignore(_) => {
                self.note_seen(id);
                (CONSENSUS_MSG_TAKEN, Some(envelope))
            }
        }
    }
}

/// Vector V13 (AM42 transport): a v4 Timeout envelope, its framed request,
/// and the result for a valid one, a corrupted signature, and a same-view
/// repeat inside and past the window -- with the gossip path's verdict on the
/// same bytes. `N42_WRITE_VECTORS=1` rewrites `testdata/consensus_msg_v1.json`.
#[cfg(test)]
mod consensus_msg_tests {
    use super::*;
    use crate::validate::{GossipVerdict, Profile1Gossip};
    use futures::executor::block_on;
    use libp2p::request_response::Codec as _;
    use n42_h2_primitives::consensus::{h2_v4_timeout_signing_message, H2V4ChainIdentity, QuorumCertificate};
    use n42_h2_wire::h2_wire::H2Timeout;
    use n42_h2_wire::{H2Message, H2V4Envelope};
    use std::time::{Duration, Instant};

    const IDENTITY: H2V4ChainIdentity = H2V4ChainIdentity { chain_id: 1144, genesis_hash: B256::repeat_byte(0x44) };
    const VECTOR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/consensus_msg_v1.json");

    fn profile1() -> Profile1Gossip {
        Profile1Gossip::new(4, crate::HeaderProfile::Ethereum)
    }

    /// Member 1's Timeout for view 100, high QC genesis, no TC.
    fn timeout_envelope() -> (Vec<u8>, [u8; 96]) {
        let key = n42_h2_primitives::BlsSecretKey::key_gen(&[0x13; 32]).expect("a key");
        let signature = key.sign_h2_v4(&h2_v4_timeout_signing_message(IDENTITY, 100));
        let sig_bytes = signature.to_bytes();
        let envelope = H2V4Envelope {
            identity: IDENTITY,
            changes_hash: B256::ZERO,
            message: H2Message::Timeout(H2Timeout {
                view: 100,
                high_qc: n42_h2_consensus::wire_bridge::qc_to_wire(&QuorumCertificate::genesis()).expect("genesis QC"),
                sender: 1,
                signature,
                high_tc: None,
            }),
        };
        (n42_h2_wire::h2_v4::encode_gossip(&envelope).expect("encodes"), sig_bytes)
    }

    /// The envelope with its signature's compression flag cleared: no longer
    /// a G2 point encoding.
    fn corrupted(bytes: &[u8], sig: &[u8; 96]) -> Vec<u8> {
        let at = bytes.windows(96).position(|w| w == sig).expect("the signature is in the envelope");
        let mut out = bytes.to_vec();
        out[at] &= 0x7f;
        out
    }

    fn peer() -> libp2p::PeerId {
        libp2p::PeerId::from_public_key(&libp2p::identity::Keypair::ed25519_from_bytes([7u8; 32]).expect("key").public())
    }

    fn gossip_result(bytes: &[u8]) -> u8 {
        match v4_consensus_verdict(IDENTITY, Some(&profile1()), bytes).0 {
            GossipVerdict::Reject(_) => CONSENSUS_MSG_INVALID,
            GossipVerdict::Accept | GossipVerdict::Ignore(_) => CONSENSUS_MSG_TAKEN,
        }
    }

    /// (name, envelope, seconds after the first copy for a repeat, result)
    fn cases() -> Vec<(&'static str, Vec<u8>, Option<u64>, u8)> {
        let (valid, sig) = timeout_envelope();
        let p1 = profile1();
        let p = peer();
        let t0 = Instant::now();
        let mut results = Vec::new();

        let (code, envelope) = ConsensusMsgInbox::default().take(p, &valid, t0, IDENTITY, Some(&p1));
        assert!(envelope.is_some(), "a valid Timeout is handed up");
        results.push(("valid", valid.clone(), None, code));

        let bad = corrupted(&valid, &sig);
        let (code, envelope) = ConsensusMsgInbox::default().take(p, &bad, t0, IDENTITY, Some(&p1));
        assert!(envelope.is_none());
        results.push(("corrupted_signature", bad, None, code));

        for (name, after) in [("repeat_within_window", 11), ("repeat_after_window", 13)] {
            let mut inbox = ConsensusMsgInbox::default();
            assert_eq!(inbox.take(p, &valid, t0, IDENTITY, Some(&p1)).0, CONSENSUS_MSG_TAKEN);
            let (code, envelope) = inbox.take(p, &valid, t0 + Duration::from_secs(after), IDENTITY, Some(&p1));
            assert!(envelope.is_none(), "a repeat is not handed up twice");
            results.push((name, valid.clone(), Some(after), code));
        }
        results
    }

    #[test]
    fn v13_consensus_msg_vector() {
        let cases = cases();
        let results: Vec<u8> = cases.iter().map(|c| c.3).collect();
        assert_eq!(
            results,
            vec![CONSENSUS_MSG_TAKEN, CONSENSUS_MSG_INVALID, CONSENSUS_MSG_RATE_LIMITED, CONSENSUS_MSG_TAKEN]
        );
        let json = serde_json::json!({
            "protocol": CONSENSUS_MSG_PROTOCOL,
            "identity": { "chain_id": IDENTITY.chain_id, "genesis_hash": format!("{:#x}", IDENTITY.genesis_hash) },
            "validator_count": 4,
            "window_secs": CONSENSUS_MSG_WINDOW.as_secs(),
            "cases": cases.iter().map(|(name, envelope, after, result)| serde_json::json!({
                "name": name,
                "envelope": hex::encode(envelope),
                "request": hex::encode(frame_consensus_msg(envelope).expect("frames")),
                "repeat_after_secs": after,
                "result": result,
            })).collect::<Vec<_>>(),
        });
        let text = serde_json::to_string_pretty(&json).expect("json") + "\n";
        if std::env::var("N42_WRITE_VECTORS").as_deref() == Ok("1") {
            std::fs::write(VECTOR, &text).expect("write the vector");
        }
        let stored = std::fs::read_to_string(VECTOR).expect("testdata/consensus_msg_v1.json");
        assert_eq!(stored, text, "V13 changed; rewrite it with N42_WRITE_VECTORS=1 only on purpose");
    }

    /// The gossip path judges the same bytes alike: accepted where the
    /// request is taken, rejected where it is invalid.
    #[test]
    fn the_gossip_path_gives_the_same_verdict_for_the_same_bytes() {
        for (name, envelope, after, result) in cases() {
            if after.is_none() {
                assert_eq!(gossip_result(&envelope), result, "{name}");
            }
        }
        // Without profile 1 as well: decode is the whole judgement on both.
        let (valid, sig) = timeout_envelope();
        let mut inbox = ConsensusMsgInbox::default();
        assert_eq!(inbox.take(peer(), &corrupted(&valid, &sig), Instant::now(), IDENTITY, None).0, CONSENSUS_MSG_INVALID);
        assert!(matches!(v4_consensus_verdict(IDENTITY, None, &corrupted(&valid, &sig)).0, GossipVerdict::Reject(_)));
    }

    /// A message the gossip path already took is answered 0 and not handed
    /// up again.
    #[test]
    fn a_message_seen_on_gossip_is_taken_without_a_second_delivery() {
        let (valid, _) = timeout_envelope();
        let mut inbox = ConsensusMsgInbox::default();
        inbox.note_seen(crate::message_id::gov5_message_id_parts(IDENTITY.genesis_hash, crate::topic::H2_V4_TOPIC, &valid));
        let (code, envelope) = inbox.take(peer(), &valid, Instant::now(), IDENTITY, Some(&profile1()));
        assert_eq!(code, CONSENSUS_MSG_TAKEN);
        assert!(envelope.is_none());
    }

    /// The codec writes exactly the framed request and reads the envelope
    /// bytes back; the response is one byte.
    #[test]
    fn the_codec_frames_the_envelope_as_the_status_request_is() {
        let (valid, _) = timeout_envelope();
        let mut codec = ConsensusMsgCodec;
        let protocol = consensus_msg_protocol();
        let mut wire = futures::io::Cursor::new(Vec::new());
        block_on(codec.write_request(&protocol, &mut wire, valid.clone())).expect("write");
        let wire = wire.into_inner();
        assert_eq!(wire, frame_consensus_msg(&valid).expect("frames"));
        let read = block_on(codec.read_request(&protocol, &mut futures::io::Cursor::new(wire))).expect("read");
        assert_eq!(read, valid);
        let mut out = futures::io::Cursor::new(Vec::new());
        block_on(codec.write_response(&protocol, &mut out, CONSENSUS_MSG_RATE_LIMITED)).expect("write");
        assert_eq!(out.into_inner(), vec![CONSENSUS_MSG_RATE_LIMITED]);
    }
}
