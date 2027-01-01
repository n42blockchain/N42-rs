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

use std::collections::HashMap;
use std::io;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::task::{Context, Poll};

use futures::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use libp2p::core::transport::PortUse;
use libp2p::core::Endpoint;
use libp2p::request_response;
use libp2p::swarm::{
    ConnectionDenied, ConnectionId, FromSwarm, NetworkBehaviour, THandler, THandlerInEvent, THandlerOutEvent, ToSwarm,
};
use libp2p::{Multiaddr, PeerId, StreamProtocol};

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
pub(crate) async fn read_framed_limit<T>(io: &mut T, max_wire: usize, max_decoded: u64) -> io::Result<Vec<u8>>
where
    T: AsyncRead + Unpin + Send,
{
    let mut buf = Vec::with_capacity(128);
    read_frames(io, &mut buf, max_wire, max_decoded).await?;
    unframe_payload_limit(&buf, max_decoded).map_err(to_io)
}

/// [`read_framed_limit`] for a payload that is counted: the length it
/// announces is taken from `reads` before any of it is read, and held until the
/// guard is dropped. Each snappy chunk is decoded as it comes, so the payload
/// is here once, and its buffer grows with what has arrived.
async fn read_counted<T>(io: &mut T, max_wire: usize, max_decoded: u64, reads: &ReadBudget) -> io::Result<(Vec<u8>, OpenRead)>
where
    T: AsyncRead + Unpin + Send,
{
    use std::io::Read as _;
    let mut open = reads.open()?;
    let mut chunk = Vec::new();
    let declared = read_declared(io, &mut chunk, max_decoded).await? as usize;
    open.take(declared)?;
    let mut wire = chunk.len();
    let mut out: Vec<u8> = Vec::new();
    // Its reader is given one chunk at a time.
    let mut decoder = snap::read::FrameDecoder::new(io::Cursor::new(Vec::new()));
    let mut skippable = 0usize;
    while out.len() < declared {
        let mut header = [0u8; 4];
        io.read_exact(&mut header).await?;
        let body_len = u32::from_le_bytes([header[1], header[2], header[3], 0]) as usize;
        wire += 4 + body_len;
        if wire > max_wire || body_len > MAX_FRAME_CHUNK {
            return Err(io::Error::new(io::ErrorKind::InvalidData, format!("snappy chunk of {body_len} bytes")));
        }
        if header[0] >= 0x80 {
            skippable += 1;
            if skippable > MAX_SKIPPABLE_CHUNKS {
                let reason = format!("more than {MAX_SKIPPABLE_CHUNKS} skippable snappy chunks");
                return Err(io::Error::new(io::ErrorKind::InvalidData, reason));
            }
        }
        chunk.clear();
        chunk.extend_from_slice(&header);
        chunk.resize(4 + body_len, 0);
        io.read_exact(&mut chunk[4..]).await?;
        let source = decoder.get_mut();
        std::mem::swap(source.get_mut(), &mut chunk);
        source.set_position(0);
        // Doubles, but not past the length announced.
        if out.capacity() - out.len() < SNAPPY_CHUNK_DECODED {
            let room = (2 * out.capacity()).max(SNAPPY_CHUNK_DECODED).min(declared);
            out.reserve_exact(room.saturating_sub(out.len()));
        }
        let left = (declared - out.len()) as u64;
        (&mut decoder).take(left + 1).read_to_end(&mut out)?;
        if out.len() > declared {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "data exceeds declared length"));
        }
    }
    Ok((out, open))
}

/// The most one snappy chunk expands to.
const SNAPPY_CHUNK_DECODED: usize = 64 << 10;

/// Longer than any snappy chunk the decoder takes.
const MAX_FRAME_CHUNK: usize = 80 << 10;

/// A chunk's buffer grows by at most this much ahead of the data.
const READ_STEP: usize = 64 << 10;

/// Appends `len` bytes to `buf` as they come, whatever length was announced.
async fn read_body<T>(io: &mut T, buf: &mut Vec<u8>, len: usize) -> io::Result<()>
where
    T: AsyncRead + Unpin + Send,
{
    let mut left = len;
    while left > 0 {
        let step = left.min(READ_STEP);
        let start = buf.len();
        buf.resize(start + step, 0);
        io.read_exact(&mut buf[start..]).await?;
        left -= step;
    }
    Ok(())
}

/// Reads the length varint into the empty `buf`, a byte at a time: the decoded
/// length, at most `max_decoded`.
async fn read_declared<T>(io: &mut T, buf: &mut Vec<u8>, max_decoded: u64) -> io::Result<u64>
where
    T: AsyncRead + Unpin + Send,
{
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
    let (declared, _) = crate::status::decode_varint(buf).map_err(to_io)?;
    if declared > max_decoded {
        return Err(to_io(crate::status::StatusError::TooLong { got: declared }));
    }
    Ok(declared)
}

/// Reads the varint and the snappy frames after it into `buf`.
async fn read_frames<T>(io: &mut T, buf: &mut Vec<u8>, max_wire: usize, max_decoded: u64) -> io::Result<()>
where
    T: AsyncRead + Unpin + Send,
{
    let declared = read_declared(io, buf, max_decoded).await?;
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
        read_body(io, buf, body_len).await?;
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
    Ok(())
}

/// Payloads of one protocol being read at the same time, all peers together.
/// A peer's first one does not count among them.
const MAX_OPEN_READS: usize = 256;
/// Of those, one peer's, over all its connections.
const MAX_PEER_READS: usize = 64;
/// Streams of one protocol on one connection, both directions together.
const MAX_STREAMS: usize = 32;

/// How many decoded bytes the payloads of one protocol may announce, from the
/// first byte read until they are taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ReadBounds {
    /// Of all peers.
    all: usize,
    /// Of one peer, over all its connections; its first payload is taken
    /// whatever its length.
    peer: usize,
    /// A peer's first payload up to this length does not count in `all`.
    first: usize,
}

/// Bodies, pushed or by hash, while the largest is no longer than `first`: up
/// to a gas limit of 82M.
const BODY_READS: ReadBounds = ReadBounds { all: 128 << 20, peer: 64 << 20, first: 8 << 20 };

impl ReadBounds {
    /// Bodies on a chain whose largest one has `largest` bytes. A peer may have
    /// four of them here, and two peers with all they may have leave room for
    /// one more.
    pub(crate) const fn bodies(largest: usize) -> Self {
        if largest <= BODY_READS.first {
            return BODY_READS;
        }
        let peer = if 4 * largest > BODY_READS.peer { 4 * largest } else { BODY_READS.peer };
        Self { all: 2 * peer + largest, peer, first: largest }
    }
}

/// Lists of transactions asked for; one is at most 4 MiB.
const INDEX_READS: ReadBounds = ReadBounds { all: 32 << 20, peer: 8 << 20, first: MAX_INDEX_LIST_BYTES as usize };

/// The payloads of one protocol that are here. libp2p clones the behaviour's
/// codec once a connection, and that clone once a stream: a clone of the first
/// has the share of the connection's peer ([`PerPeer`]), and its own clones
/// have the same. A payload past a bound is not read: its block still comes by
/// another road.
#[derive(Debug)]
struct ReadBudget {
    bounds: ReadBounds,
    all: Arc<OpenReads>,
    peers: PeerShares,
    /// `None` in the behaviour's own codec, which reads nothing.
    share: Option<Arc<OpenReads>>,
}

#[derive(Debug, Default)]
struct OpenReads {
    count: std::sync::atomic::AtomicUsize,
    bytes: std::sync::atomic::AtomicUsize,
}

/// What each peer has open, kept while one of its connections or payloads is
/// here.
#[derive(Debug, Clone, Default)]
struct PeerShares(Arc<Mutex<Shares>>);

#[derive(Debug, Default)]
struct Shares {
    /// Whose connection the behaviour's codec is being cloned for.
    connecting: Option<PeerId>,
    known: HashMap<PeerId, Weak<OpenReads>>,
}

impl PeerShares {
    fn lock(&self) -> MutexGuard<'_, Shares> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Runs `connect`, in which a codec cloned from the behaviour's gets
    /// `peer`'s share.
    fn connecting<R>(&self, peer: PeerId, connect: impl FnOnce() -> R) -> R {
        self.lock().connecting = Some(peer);
        let connected = connect();
        self.lock().connecting = None;
        connected
    }

    fn share(&self) -> Arc<OpenReads> {
        let mut shares = self.lock();
        let Some(peer) = shares.connecting else { return Arc::default() };
        if let Some(share) = shares.known.get(&peer).and_then(Weak::upgrade) {
            return share;
        }
        shares.known.retain(|_, share| share.strong_count() > 0);
        let share = Arc::default();
        shares.known.insert(peer, Arc::downgrade(&share));
        share
    }
}

impl Clone for ReadBudget {
    fn clone(&self) -> Self {
        Self {
            bounds: self.bounds,
            all: self.all.clone(),
            peers: self.peers.clone(),
            share: Some(self.share.clone().unwrap_or_else(|| self.peers.share())),
        }
    }
}

impl ReadBudget {
    fn new(bounds: ReadBounds) -> Self {
        Self { bounds, all: Default::default(), peers: Default::default(), share: None }
    }

    fn open(&self) -> io::Result<OpenRead> {
        let share = self.share.clone().unwrap_or_else(|| self.peers.share());
        let before = take(&share.count, 1, MAX_PEER_READS)?;
        let mut open =
            OpenRead { bounds: self.bounds, all: self.all.clone(), share, bytes: 0, of_all: 0, counted: false };
        if before > 0 {
            take(&open.all.count, 1, MAX_OPEN_READS)?;
            open.counted = true;
        }
        Ok(open)
    }
}

/// One payload that is being read or waits to be taken; gives back what it
/// took when it is dropped.
#[derive(Debug)]
pub(crate) struct OpenRead {
    bounds: ReadBounds,
    all: Arc<OpenReads>,
    share: Arc<OpenReads>,
    /// Taken of the peer's share.
    bytes: usize,
    /// Taken of what all share.
    of_all: usize,
    /// Whether it counts among all peers' [`MAX_OPEN_READS`].
    counted: bool,
}

impl OpenRead {
    /// Takes room for `len` decoded bytes, once.
    fn take(&mut self, len: usize) -> io::Result<()> {
        use std::sync::atomic::Ordering::Relaxed;
        let bounds = self.bounds;
        let before = self
            .share
            .bytes
            .try_update(Relaxed, Relaxed, |held| {
                held.checked_add(len).filter(|sum| held == 0 || *sum <= bounds.peer)
            })
            .map_err(|_| no_room())?;
        self.bytes = len;
        if before > 0 || len > bounds.first {
            take(&self.all.bytes, len, bounds.all)?;
            self.of_all = len;
        }
        Ok(())
    }
}

impl Drop for OpenRead {
    fn drop(&mut self) {
        use std::sync::atomic::Ordering::Relaxed;
        self.share.bytes.fetch_sub(self.bytes, Relaxed);
        self.share.count.fetch_sub(1, Relaxed);
        self.all.bytes.fetch_sub(self.of_all, Relaxed);
        self.all.count.fetch_sub(usize::from(self.counted), Relaxed);
    }
}

/// Takes `by` of `max`; what was taken before.
fn take(from: &std::sync::atomic::AtomicUsize, by: usize, max: usize) -> io::Result<usize> {
    use std::sync::atomic::Ordering::Relaxed;
    from.try_update(Relaxed, Relaxed, |held| held.checked_add(by).filter(|held| *held <= max))
        .map_err(|_| no_room())
}

fn no_room() -> io::Error {
    io::Error::other("no room for another payload")
}

/// A message and the room it takes here, held until it is taken apart.
#[derive(Debug)]
pub struct Counted<T> {
    /// The message.
    pub message: T,
    pub(crate) room: Option<OpenRead>,
}

impl<T> From<T> for Counted<T> {
    fn from(message: T) -> Self {
        Self { message, room: None }
    }
}

/// A request-response behaviour whose codec counts what it reads by peer: the
/// connections of one peer have one share.
#[allow(missing_debug_implementations)]
pub struct PerPeer<C: request_response::Codec + Clone + Send + 'static> {
    inner: request_response::Behaviour<C>,
    peers: PeerShares,
    #[cfg(test)]
    pub(crate) bounds: ReadBounds,
}

impl<C: request_response::Codec + Clone + Send + 'static> std::ops::Deref for PerPeer<C> {
    type Target = request_response::Behaviour<C>;

    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

impl<C: request_response::Codec + Clone + Send + 'static> std::ops::DerefMut for PerPeer<C> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.inner
    }
}

impl<C: request_response::Codec + Clone + Send + 'static> NetworkBehaviour for PerPeer<C> {
    type ConnectionHandler = <request_response::Behaviour<C> as NetworkBehaviour>::ConnectionHandler;
    type ToSwarm = <request_response::Behaviour<C> as NetworkBehaviour>::ToSwarm;

    fn handle_pending_inbound_connection(
        &mut self,
        id: ConnectionId,
        local: &Multiaddr,
        remote: &Multiaddr,
    ) -> Result<(), ConnectionDenied> {
        self.inner.handle_pending_inbound_connection(id, local, remote)
    }

    fn handle_established_inbound_connection(
        &mut self,
        id: ConnectionId,
        peer: PeerId,
        local: &Multiaddr,
        remote: &Multiaddr,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        let Self { inner, peers, .. } = self;
        peers.connecting(peer, || inner.handle_established_inbound_connection(id, peer, local, remote))
    }

    fn handle_pending_outbound_connection(
        &mut self,
        id: ConnectionId,
        peer: Option<PeerId>,
        addresses: &[Multiaddr],
        role: Endpoint,
    ) -> Result<Vec<Multiaddr>, ConnectionDenied> {
        self.inner.handle_pending_outbound_connection(id, peer, addresses, role)
    }

    fn handle_established_outbound_connection(
        &mut self,
        id: ConnectionId,
        peer: PeerId,
        address: &Multiaddr,
        role: Endpoint,
        port_use: PortUse,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        let Self { inner, peers, .. } = self;
        peers.connecting(peer, || inner.handle_established_outbound_connection(id, peer, address, role, port_use))
    }

    fn on_swarm_event(&mut self, event: FromSwarm<'_>) {
        self.inner.on_swarm_event(event);
    }

    fn on_connection_handler_event(&mut self, peer: PeerId, id: ConnectionId, event: THandlerOutEvent<Self>) {
        self.inner.on_connection_handler_event(peer, id, event);
    }

    fn poll(&mut self, cx: &mut Context<'_>) -> Poll<ToSwarm<Self::ToSwarm, THandlerInEvent<Self>>> {
        self.inner.poll(cx)
    }
}

fn few_streams() -> request_response::Config {
    request_response::Config::default().with_max_concurrent_streams(MAX_STREAMS)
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
#[derive(Debug, Clone)]
pub struct BlockByHashCodec {
    reads: ReadBudget,
}

impl Default for BlockByHashCodec {
    fn default() -> Self {
        Self { reads: ReadBudget::new(BODY_READS) }
    }
}

impl request_response::Codec for BlockByHashCodec {
    type Protocol = StreamProtocol;
    type Request = B256;
    type Response = Counted<BlockReply>;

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
            let reason = format!("code {}: {}", code[0], String::from_utf8_lossy(&message));
            return Ok(Counted { message: Err(reason), room: None });
        }
        let mut fork_digest = [0u8; 4];
        io.read_exact(&mut fork_digest).await?;
        let max = crate::config::max_block_chunk();
        let (rlp, room) = read_counted(io, block_wire_bytes(max), max, &self.reads).await?;
        Ok(Counted { message: Ok(BlockChunk { fork_digest, rlp: rlp.into() }), room: Some(room) })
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
        let out = encode_block_by_hash_reply(&reply.message).map_err(to_io)?;
        io.write_all(&out).await?;
        io.close().await
    }
}

/// The message of a `block_by_hash` request refused for want of room.
pub(crate) const SERVER_BUSY: &str = "server busy";

/// A `block_by_hash` reply: a block as [`encode_block_reply`]; a miss, which
/// the standard answers with [`RESPONSE_CODE_RESOURCE_UNAVAILABLE`]; or
/// [`SERVER_BUSY`], [`RESPONSE_CODE_SERVER_ERROR`].
pub fn encode_block_by_hash_reply(reply: &BlockReply) -> Result<Vec<u8>, crate::status::StatusError> {
    match reply {
        Err(message) if message != SERVER_BUSY => {
            let mut out = vec![RESPONSE_CODE_RESOURCE_UNAVAILABLE];
            out.extend_from_slice(&frame_payload(message.as_bytes())?);
            Ok(out)
        }
        _ => encode_block_reply(reply),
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

/// The inverse of [`encode_block_reply`] for a successful reply held as a
/// whole (a file): the block, or why the bytes are not one. A reply decodes to
/// at most `max_decoded` bytes, and nothing may follow it.
pub fn decode_block_reply(bytes: &[u8], max_decoded: u64) -> Result<BlockChunk, String> {
    let (code, rest) = bytes.split_first().ok_or("empty")?;
    if *code != RESPONSE_CODE_SUCCESS {
        return Err(format!("reply code {code}, not a block"));
    }
    let (digest, framed) = rest.split_first_chunk::<4>().ok_or("no fork digest")?;
    match crate::status::framed_len_limit(framed, max_decoded).map_err(|err| err.to_string())? {
        Some(len) if len == framed.len() => {}
        Some(len) => return Err(format!("{} bytes after the block", framed.len().saturating_sub(len))),
        None => return Err("cut off".to_owned()),
    }
    let rlp = crate::status::unframe_payload_limit(framed, max_decoded).map_err(|err| err.to_string())?;
    Ok(BlockChunk { fork_digest: *digest, rlp: rlp.into() })
}

/// The request-response behaviour for the protocol.
pub type BlockByHashBehaviour = PerPeer<BlockByHashCodec>;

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

/// The longest index list: a count and that many positions.
const MAX_INDEX_LIST_BYTES: u64 = 4 + 4 * MAX_BLOCK_TXNS_INDICES as u64;

/// The codec for [`BLOCK_TXNS_PROTOCOL`].
#[derive(Debug, Clone)]
pub struct BlockTxnsCodec {
    reads: ReadBudget,
}

impl Default for BlockTxnsCodec {
    fn default() -> Self {
        Self { reads: ReadBudget::new(INDEX_READS) }
    }
}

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
    type Request = Counted<BlockTxnsRequest>;
    type Response = BlockTxnsReply;

    async fn read_request<T>(&mut self, _: &Self::Protocol, io: &mut T) -> io::Result<Self::Request>
    where
        T: AsyncRead + Unpin + Send,
    {
        let mut hash = [0u8; 32];
        io.read_exact(&mut hash).await?;
        let (payload, room) =
            read_counted(io, block_wire_bytes(MAX_INDEX_LIST_BYTES), MAX_INDEX_LIST_BYTES, &self.reads).await?;
        let message = BlockTxnsRequest { hash: B256::from(hash), indices: decode_indices(&payload)? };
        Ok(Counted { message, room: Some(room) })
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
        let request = request.message;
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
pub type BlockTxnsBehaviour = PerPeer<BlockTxnsCodec>;

/// Serving and requesting named transactions.
pub fn block_txns_behaviour() -> BlockTxnsBehaviour {
    let codec = BlockTxnsCodec::default();
    let peers = codec.reads.peers.clone();
    #[cfg(test)]
    let bounds = codec.reads.bounds;
    let protocols = [(block_txns_protocol(), request_response::ProtocolSupport::Full)];
    PerPeer { inner: request_response::Behaviour::with_codec(codec, protocols, few_streams()), peers, #[cfg(test)] bounds }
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
        block_on(BlockTxnsCodec::default().write_request(&block_txns_protocol(), &mut wire, request.clone().into()))
            .expect("write");
        let back = block_on(BlockTxnsCodec::default().read_request(&block_txns_protocol(), &mut wire.as_slice()))
            .expect("read");
        assert_eq!(back.message, request);
    }

    #[test]
    fn an_answer_round_trips_in_both_shapes() {
        for reply in [Ok(txns()), Ok(Vec::new()), Err("no such block".to_owned())] {
            let mut wire = Vec::new();
            block_on(BlockTxnsCodec::default().write_response(&block_txns_protocol(), &mut wire, reply.clone()))
                .expect("write");
            let back =
                block_on(BlockTxnsCodec::default().read_response(&block_txns_protocol(), &mut wire.as_slice()))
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
/// The request is the response code 0 and a [`BlockChunk`], byte for byte what
/// `block_by_hash` answers with, so a pushed body takes the path a fetched one
/// already takes and there is no second decoder to keep honest. A request
/// without the code in front is read too. The response is an acknowledgement,
/// which is what makes a fanout countable: a leader can tell whether all six
/// members have the body, and gossip stays as the fallback for the ones that do
/// not answer.
pub const BLOCK_PUSH_PROTOCOL: &str = "/rpc/block_push/1/ssz_snappy";

/// The protocol as libp2p names it.
pub fn block_push_protocol() -> StreamProtocol {
    StreamProtocol::new(BLOCK_PUSH_PROTOCOL)
}

/// Codec for [`BLOCK_PUSH_PROTOCOL`]: a chunk out, a response code back.
#[derive(Debug, Clone)]
pub struct BlockPushCodec {
    reads: ReadBudget,
    /// This network's fork digest: a request that begins with it has no code
    /// in front.
    digest: Option<[u8; 4]>,
}

impl Default for BlockPushCodec {
    fn default() -> Self {
        Self { reads: ReadBudget::new(BODY_READS), digest: None }
    }
}

impl request_response::Codec for BlockPushCodec {
    type Protocol = StreamProtocol;
    type Request = Counted<BlockChunk>;
    type Response = u8;

    async fn read_request<T>(&mut self, _: &Self::Protocol, io: &mut T) -> io::Result<Self::Request>
    where
        T: AsyncRead + Unpin + Send,
    {
        let mut fork_digest = [0u8; 4];
        io.read_exact(&mut fork_digest).await?;
        // A digest may begin with the code's zero, so our own one goes first.
        if self.digest != Some(fork_digest) && fork_digest[0] == RESPONSE_CODE_SUCCESS {
            fork_digest.rotate_left(1);
            io.read_exact(&mut fork_digest[3..]).await?;
        }
        let max = crate::config::max_block_chunk();
        let (rlp, room) = read_counted(io, block_wire_bytes(max), max, &self.reads).await?;
        Ok(Counted { message: BlockChunk { fork_digest, rlp: rlp.into() }, room: Some(room) })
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
        let chunk = chunk.message;
        io.write_all(&[RESPONSE_CODE_SUCCESS]).await?;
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
pub type BlockPushBehaviour = PerPeer<BlockPushCodec>;

/// Pushing and accepting on the network of `digest`, the bodies read within
/// `bounds`.
pub(crate) fn block_push_behaviour(bounds: ReadBounds, digest: [u8; 4]) -> BlockPushBehaviour {
    let codec = BlockPushCodec { reads: ReadBudget::new(bounds), digest: Some(digest) };
    let peers = codec.reads.peers.clone();
    #[cfg(test)]
    let bounds = codec.reads.bounds;
    let protocols = [(block_push_protocol(), request_response::ProtocolSupport::Full)];
    PerPeer { inner: request_response::Behaviour::with_codec(codec, protocols, few_streams()), peers, #[cfg(test)] bounds }
}

#[cfg(test)]
mod block_push_tests {
    use super::*;
    use futures::executor::block_on;
    use libp2p::request_response::Codec as _;

    /// Both forms are read, whatever the digest begins with, and the one with
    /// the code in front is written.
    #[test]
    fn a_push_is_read_with_and_without_the_code() {
        let vectors: serde_json::Value =
            serde_json::from_str(include_str!("../testdata/block_push_1.json")).expect("the vectors");
        let bytes = |at: &str| alloy_primitives::hex::decode(vectors.pointer(at).and_then(|v| v.as_str()).expect(at)).expect(at);
        let genesis = bytes("/genesis_hash");
        let ours: [u8; 4] = genesis[..4].try_into().expect("four bytes");
        let read = |own: [u8; 4], mut wire: &[u8]| {
            let mut codec = BlockPushCodec { digest: Some(own), ..Default::default() };
            block_on(codec.read_request(&block_push_protocol(), &mut wire)).map(|read| read.message)
        };
        for (stream, rlp) in [("/block/stream", "/block/rlp"), ("/frames_only/stream", "/frames_only/payload")] {
            let (stream, rlp) = (bytes(stream), bytes(rlp));
            for wire in [&stream[..], &stream[1..]] {
                let back = read(ours, wire).expect("read");
                assert_eq!((back.fork_digest, &back.rlp[..]), (ours, &rlp[..]));
            }
            let mut wire = Vec::new();
            let chunk = BlockChunk { fork_digest: ours, rlp: rlp.clone().into() };
            block_on(BlockPushCodec::default().write_request(&block_push_protocol(), &mut wire, chunk.into())).expect("write");
            assert_eq!(wire[..5], stream[..5]);
            assert_eq!(read(ours, &wire).expect("read").rlp[..], rlp[..]);
            // Digests that begin with the code's zero.
            for own in [[0, 1, 2, 3], [0, 0, 1, 2], [0, 0, 0, 1]] {
                let mut wire = stream.clone();
                wire[1..5].copy_from_slice(&own);
                assert_eq!(read(own, &wire).expect("with it").fork_digest, own);
                assert_eq!(read(own, &wire[1..]).expect("without it").fork_digest, own);
            }
            // Another network's is named as what it is.
            assert_eq!(read([1; 4], &stream).expect("read").fork_digest, ours);
        }
    }

    /// A pushed body is the same bytes `block_by_hash` answers with, which is
    /// the whole reason the receiving side needs no second decoder.
    #[test]
    fn a_pushed_chunk_round_trips() {
        let chunk = BlockChunk {
            fork_digest: [0x11, 0x24, 0x89, 0xf0],
            rlp: alloy_primitives::Bytes::from_static(&[0xc4, 0xc0, 0xc0, 0xc0, 0xc0]),
        };
        let mut wire = Vec::new();
        block_on(BlockPushCodec::default().write_request(&block_push_protocol(), &mut wire, chunk.clone().into()))
            .expect("write");
        let back = block_on(BlockPushCodec::default().read_request(&block_push_protocol(), &mut wire.as_slice()))
            .expect("read");
        assert_eq!(back.message, chunk);
    }

    #[test]
    fn an_acknowledgement_round_trips() {
        let mut wire = Vec::new();
        block_on(BlockPushCodec::default().write_response(&block_push_protocol(), &mut wire, RESPONSE_CODE_SUCCESS))
            .expect("write");
        let code = block_on(BlockPushCodec::default().read_response(&block_push_protocol(), &mut wire.as_slice()))
            .expect("read");
        assert_eq!(code, RESPONSE_CODE_SUCCESS);
    }
}

/// Serving and requesting, the bodies read within `bounds`.
pub(crate) fn block_by_hash_behaviour(bounds: ReadBounds) -> BlockByHashBehaviour {
    let codec = BlockByHashCodec { reads: ReadBudget::new(bounds) };
    let peers = codec.reads.peers.clone();
    #[cfg(test)]
    let bounds = codec.reads.bounds;
    let protocols = [(block_by_hash_protocol(), request_response::ProtocolSupport::Full)];
    let inner = request_response::Behaviour::with_codec(codec, protocols, request_response::Config::default());
    PerPeer { inner, peers, #[cfg(test)] bounds }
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
        let mut codec = BlockByHashCodec::default();
        let proto = block_by_hash_protocol();
        let reply = block_on(codec.read_response(&proto, &mut futures::io::Cursor::new(bytes))).unwrap();
        assert_eq!(reply.message, Ok(chunk));
    }

    /// The reply as a whole in a file: the same block, and nothing cut off,
    /// added, oversized or refused passes for one.
    #[test]
    fn a_whole_reply_decodes_strictly() {
        let chunk = BlockChunk { fork_digest: [1, 2, 3, 4], rlp: alloy_primitives::Bytes::from(vec![7u8; 100_000]) };
        let bytes = encode_block_reply(&Ok(chunk.clone())).unwrap();
        assert_eq!(decode_block_reply(&bytes, 100_000), Ok(chunk));
        assert!(decode_block_reply(&bytes, 99_999).is_err(), "over the bound");
        assert_eq!(decode_block_reply(&[&bytes[..], b"x"].concat(), 100_000), Err("1 bytes after the block".to_owned()));
        for cut in [0, 1, 4, 5, 6, bytes.len() / 2, bytes.len() - 1] {
            assert!(decode_block_reply(&bytes[..cut], 100_000).is_err(), "cut at {cut}");
        }
        let miss = encode_block_by_hash_reply(&Err("block not found".into())).unwrap();
        assert!(decode_block_reply(&miss, 100_000).is_err());
    }

    #[test]
    fn a_missing_block_is_resource_unavailable_with_a_framed_message() {
        let bytes = encode_block_by_hash_reply(&Err("block not found".into())).unwrap();
        assert_eq!(bytes[0], 0x03, "the standard's by-hash miss code");
        assert_eq!(bytes[0], RESPONSE_CODE_RESOURCE_UNAVAILABLE);
        assert_eq!(unframe_payload(&bytes[1..]).unwrap(), b"block not found");
        let mut codec = BlockByHashCodec::default();
        let proto = block_by_hash_protocol();
        let reply = block_on(codec.read_response(&proto, &mut futures::io::Cursor::new(bytes))).unwrap();
        assert_eq!(reply.message, Err("code 3: block not found".into()));
        // What the server writes for a miss is the same bytes.
        let mut wire = Vec::new();
        block_on(codec.write_response(&proto, &mut wire, Counted { message: Err("block not found".into()), room: None })).unwrap();
        assert_eq!(wire[0], RESPONSE_CODE_RESOURCE_UNAVAILABLE);
        // No room now is not a miss.
        assert_eq!(encode_block_by_hash_reply(&Err("server busy".into())).unwrap()[0], RESPONSE_CODE_SERVER_ERROR);
    }

    #[test]
    fn the_request_is_the_bare_hash() {
        let mut codec = BlockByHashCodec::default();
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
/// stays under it. A request with a byte budget of its own is read up to that.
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
    /// The bytes its reply was asked for with (`0`: no budget was named).
    max_bytes: u64,
}

impl BodiesByRangeCodec {
    /// A codec that stops reading a reply `deadline` after writing its
    /// request, keeping the blocks received by then.
    pub const fn with_read_deadline(deadline: std::time::Duration) -> Self {
        Self { read_deadline: Some(deadline), sent_at: None, max_bytes: 0 }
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
    /// The range, and the asker's byte budget, which this version's wire does
    /// not carry (`0`: none).
    type Request = (RangeRequest, u64);
    type Response = RangeReply;

    async fn read_request<T>(&mut self, _: &Self::Protocol, io: &mut T) -> io::Result<Self::Request>
    where
        T: AsyncRead + Unpin + Send,
    {
        let ssz = read_framed(io).await?;
        let request = RangeRequest::from_ssz(&ssz).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        Ok((request, 0))
    }

    async fn read_response<T>(&mut self, _: &Self::Protocol, io: &mut T) -> io::Result<Self::Response>
    where
        T: AsyncRead + Unpin + Send,
    {
        let deadline = self.read_deadline.map(|after| self.sent_at.unwrap_or_else(tokio::time::Instant::now) + after);
        let mut chunks: Vec<BlockChunk> = Vec::new();
        let mut buffered = 0usize;
        let most = match self.max_bytes {
            0 => MAX_RANGE_READ_BYTES,
            asked => MAX_RANGE_READ_BYTES.min(asked as usize),
        };
        loop {
            if buffered >= most {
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
        (request, max_bytes): Self::Request,
    ) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        if self.read_deadline.is_some() {
            self.sent_at = Some(tokio::time::Instant::now());
        }
        self.max_bytes = max_bytes;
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
        block_on(codec.write_request(&proto, &mut wire, (request, 9))).unwrap();
        let back = block_on(codec.read_request(&proto, &mut futures::io::Cursor::new(wire))).unwrap();
        assert_eq!(back, (request, 0), "the wire has no byte budget");
    }

    #[test]
    fn a_range_reply_is_read_up_to_the_bytes_asked_for() {
        let proto = bodies_by_range_protocol();
        let wire = blocks_wire(&two_blocks());
        for (max_bytes, blocks) in [(0, 2), (1, 1), (5, 1), (6, 2), (u64::MAX, 2)] {
            let mut codec = BodiesByRangeCodec::default();
            let request = RangeRequest { start: 1, count: 2, step: 1 };
            block_on(codec.write_request(&proto, &mut Vec::new(), (request, max_bytes))).unwrap();
            let reply = block_on(codec.read_response(&proto, &mut &wire[..])).unwrap().unwrap();
            assert_eq!(reply.len(), blocks, "{max_bytes}");
        }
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
        block_on(codec.write_request(&proto, &mut Vec::new(), (RangeRequest { start: 1, count: 5, step: 1 }, 0))).unwrap();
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

#[cfg(test)]
mod read_bound_tests {
    use super::*;
    use futures::executor::block_on;
    use libp2p::request_response::Codec as _;
    use std::pin::Pin;
    use std::task::{Context, Poll};

    /// Gives `data` in pieces of `piece` bytes, each after a wait.
    struct Slow {
        data: Vec<u8>,
        at: usize,
        piece: usize,
        waited: bool,
    }

    impl AsyncRead for Slow {
        fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
            self.waited = !self.waited;
            if self.waited {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            let n = self.piece.min(buf.len()).min(self.data.len() - self.at);
            buf[..n].copy_from_slice(&self.data[self.at..self.at + n]);
            self.at += n;
            Poll::Ready(Ok(n))
        }
    }

    /// Bytes snappy does not shorten.
    fn noise(len: usize) -> alloy_primitives::Bytes {
        let mut state = 1u32;
        let next = |_| {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (state >> 24) as u8
        };
        (0..len).map(next).collect::<Vec<u8>>().into()
    }

    fn held(from: &std::sync::atomic::AtomicUsize) -> usize {
        from.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// A chunk header that announces 16 MB and no byte of it: the buffer holds
    /// one step.
    #[test]
    fn an_announced_length_makes_no_room() {
        let mut wire = Vec::new();
        let mut declared = 32u64 << 20;
        while declared >= 0x80 {
            wire.push(declared as u8 | 0x80);
            declared >>= 7;
        }
        wire.push(declared as u8);
        wire.extend_from_slice(&[0x01, 0xff, 0xff, 0xff]);
        let mut buf = Vec::new();
        block_on(read_frames(&mut wire.as_slice(), &mut buf, 64 << 20, 64 << 20)).expect_err("ends");
        assert!(buf.capacity() <= 2 * READ_STEP, "{}", buf.capacity());
    }

    /// The decoded length counts from the first byte on, however short the
    /// compressed form is, and until the payload is taken.
    #[test]
    fn a_payload_counts_with_its_decoded_length_until_it_is_taken() {
        const LEN: usize = 20 << 20;
        let chunk = BlockChunk { fork_digest: [0; 4], rlp: vec![0u8; LEN].into() };
        let mut wire = Vec::new();
        block_on(BlockPushCodec::default().write_request(&block_push_protocol(), &mut wire, chunk.into())).expect("write");
        assert!(wire.len() < LEN / 10);
        let codec = BlockPushCodec::default();
        let read = |codec: &BlockPushCodec| {
            block_on(codec.clone().read_request(&block_push_protocol(), &mut wire.as_slice()))
        };
        // One peer: its streams share what it may hold.
        let one = codec.clone();
        let mut waiting: Vec<_> = (0..3).map(|_| read(&one).expect("within the share")).collect();
        assert!(read(&one).is_err(), "past the peer's share");
        assert_eq!(waiting[0].message.rlp.len(), LEN);
        // Others have theirs until all of it is taken.
        let others: Vec<_> = (0..3).map(|_| read(&codec.clone()).expect("within")).collect();
        assert_eq!(held(&codec.reads.all.bytes), 6 * LEN);
        assert!(read(&codec.clone()).is_err(), "past what all share");
        waiting.pop();
        read(&codec.clone()).expect("the room came back");
        drop((waiting, others));
        assert_eq!((held(&codec.reads.all.count), held(&codec.reads.all.bytes)), (0, 0));
    }

    /// With all of it taken, a peer's first block of an honest size is still
    /// read; its second is not.
    #[test]
    fn a_peers_first_block_is_read_whatever_others_hold() {
        let codec = BlockPushCodec::default();
        let full: Vec<_> = (0..2)
            .map(|_| {
                let mut open = codec.clone().reads.open().expect("within");
                open.take(BODY_READS.peer).expect("within");
                open
            })
            .collect();
        let leader = codec.clone();
        let mut wire = Vec::new();
        let chunk = BlockChunk { fork_digest: [0; 4], rlp: noise(BODY_READS.first) };
        block_on(BlockPushCodec::default().write_request(&block_push_protocol(), &mut wire, chunk.into())).expect("write");
        let read = || block_on(leader.clone().read_request(&block_push_protocol(), &mut wire.as_slice()));
        let first = read().expect("the first");
        assert!(read().is_err());
        drop(first);
        read().expect("the first again");
        drop(full);
        assert_eq!(held(&codec.reads.all.bytes), 0);
    }

    /// At 30M gas the bounds are the least there are, and so they are at every
    /// limit whose largest body is no longer than a first one.
    #[test]
    fn the_read_bounds_at_30m_gas_are_the_least() {
        let bounds = |gas| ReadBounds::bodies(crate::config::largest_body(gas, MAX_BLOCK_CHUNK));
        let least = ReadBounds { all: 128 << 20, peer: 64 << 20, first: 8 << 20 };
        for gas in [0, 4_700_000, 30_000_000, 60_000_000, 82_000_000] {
            assert_eq!(bounds(gas), least, "{gas}");
        }
        for gas in [83_000_000, 150_000_000, 480_000_000, 1_000_000_000] {
            let ReadBounds { all, peer, first } = bounds(gas);
            assert!(first > least.first && peer >= least.peer.max(4 * first) && all > 2 * peer, "{gas}");
        }
    }

    /// At 480M gas the largest body there can be (47,933,690 bytes were
    /// measured, of zero calldata) is no longer than a first one, and at any
    /// limit none is longer than what is read at all.
    #[test]
    fn the_largest_body_covers_a_full_block() {
        assert_eq!(crate::config::largest_body(30_000_000, MAX_BLOCK_CHUNK), 3_131_072);
        let largest = crate::config::largest_body(480_000_000, MAX_BLOCK_CHUNK);
        assert_eq!(largest, 48_131_072);
        assert!(47_933_690 <= largest);
        assert_eq!(crate::config::largest_body(3_400_000_000, MAX_BLOCK_CHUNK), MAX_BLOCK_CHUNK as usize);
        assert_eq!(crate::config::largest_body(u64::MAX, 1 << 20), 1 << 20);
    }

    /// At 480M gas a first body of L is read whatever others hold, and four of
    /// 26 MB of one peer.
    #[test]
    fn a_first_body_of_a_480m_chain_is_read_whatever_others_hold() {
        let bounds = ReadBounds::bodies(crate::config::largest_body(480_000_000, MAX_BLOCK_CHUNK));
        let codec = BlockPushCodec { reads: ReadBudget::new(bounds), digest: None };
        let take = |codec: &BlockPushCodec, len: usize| {
            let mut open = codec.reads.open()?;
            open.take(len).map(|()| open)
        };
        let mut held_by_two = Vec::new();
        for _ in 0..2 {
            let peer = connection(&codec, PeerId::random());
            while let Ok(open) = take(&peer, MAX_BLOCK_CHUNK as usize) {
                held_by_two.push(open);
            }
            while let Ok(open) = take(&peer, 1 << 20) {
                held_by_two.push(open);
            }
        }
        let (leader, other) = (connection(&codec, PeerId::random()), connection(&codec, PeerId::random()));
        let blocks = [take(&leader, bounds.first).expect("the first"), take(&leader, bounds.first).expect("the second")];
        take(&other, bounds.first).expect("another peer's");
        drop(blocks);
        drop(held_by_two);
        let untaken: Vec<_> = (0..4).map(|n| take(&leader, 26_000_000).unwrap_or_else(|_| panic!("push {n}"))).collect();
        drop(untaken);
        assert_eq!((held(&codec.reads.all.count), held(&codec.reads.all.bytes)), (0, 0));
    }

    /// What is not snappy, has another checksum or another length is refused,
    /// and gives its room back.
    #[test]
    fn a_damaged_payload_is_refused_and_holds_nothing() {
        let codec = BlockPushCodec::default();
        let mut wire = Vec::new();
        let chunk = BlockChunk { fork_digest: [0; 4], rlp: noise(200_000) };
        block_on(BlockPushCodec::default().write_request(&block_push_protocol(), &mut wire, chunk.into())).expect("write");
        // The code and the fork digest, a varint of three bytes, the
        // identifier's ten, a chunk's header of four: the checksum after them.
        for at in [5 + 3, 5 + 3 + 10 + 4, wire.len() - 1] {
            let mut damaged = wire.clone();
            damaged[at] ^= 1;
            assert!(block_on(codec.clone().read_request(&block_push_protocol(), &mut damaged.as_slice())).is_err(), "{at}");
        }
        assert!(block_on(codec.clone().read_request(&block_push_protocol(), &mut &wire[..wire.len() - 1])).is_err());
        let mut longer = wire.clone();
        longer[5] -= 1;
        assert!(block_on(codec.clone().read_request(&block_push_protocol(), &mut longer.as_slice())).is_err());
        assert_eq!((held(&codec.reads.all.count), held(&codec.reads.all.bytes)), (0, 0));
    }

    /// A sender whose bytes trickle in is read to the end.
    #[test]
    fn a_slow_sender_is_read_to_the_end() {
        let chunk = BlockChunk { fork_digest: [1, 2, 3, 4], rlp: noise(300_000) };
        let mut wire = Vec::new();
        block_on(BlockPushCodec::default().write_request(&block_push_protocol(), &mut wire, chunk.clone().into())).expect("write");
        let mut slow = Slow { data: wire, at: 0, piece: 1_000, waited: false };
        let back = block_on(BlockPushCodec::default().read_request(&block_push_protocol(), &mut slow)).expect("read");
        assert_eq!(back.message.rlp, chunk.rlp);
    }

    /// The codec of one more connection of `peer`.
    fn connection(codec: &BlockPushCodec, peer: PeerId) -> BlockPushCodec {
        codec.reads.peers.connecting(peer, || codec.clone())
    }

    /// Payloads whose length has not come hold the places of their own peer,
    /// over all its connections, and no more: a leader's push is read beside
    /// two such peers, and also when others have taken every place there is.
    #[test]
    fn a_leaders_push_is_read_whatever_others_have_open() {
        let codec = BlockPushCodec::default();
        let mut wire = Vec::new();
        let chunk = BlockChunk { fork_digest: [0; 4], rlp: noise(200_000) };
        block_on(BlockPushCodec::default().write_request(&block_push_protocol(), &mut wire, chunk.into())).expect("write");
        let push = |leader| block_on(connection(&codec, leader).read_request(&block_push_protocol(), &mut wire.as_slice()));
        let leader = PeerId::random();
        let mut idle = Vec::new();
        let mut open_all = |peer: PeerId| {
            let before = idle.len();
            for _ in 0..4 {
                let connection = connection(&codec, peer);
                idle.extend((0..MAX_STREAMS).filter_map(|_| connection.reads.open().ok()));
            }
            idle.len() - before
        };
        assert_eq!([open_all(PeerId::random()), open_all(PeerId::random())], [MAX_PEER_READS; 2]);
        let pushes: Vec<_> = (0..MAX_STREAMS).map(|_| push(leader).expect("beside two peers")).collect();
        drop(pushes);
        while open_all(PeerId::random()) == MAX_PEER_READS {}
        assert_eq!(held(&codec.reads.all.count), MAX_OPEN_READS);
        let first = push(leader).expect("the first");
        assert!(push(leader).is_err(), "no place for a second");
        drop(first);
        push(leader).expect("the first again");
        drop(idle);
        assert_eq!((held(&codec.reads.all.count), held(&codec.reads.all.bytes)), (0, 0));
    }

    /// The behaviour gives all connections of a peer one share, whoever dialed,
    /// and forgets it with them.
    #[test]
    fn connections_of_one_peer_have_one_share() {
        let mut behaviour = block_push_behaviour(BODY_READS, [0; 4]);
        let address: Multiaddr = "/ip4/127.0.0.1/tcp/1".parse().expect("an address");
        let (one, other) = (PeerId::random(), PeerId::random());
        let mut handlers = Vec::new();
        for (id, peer) in [one, one, one, other].into_iter().enumerate() {
            let id = ConnectionId::new_unchecked(id);
            handlers.push(behaviour.handle_established_inbound_connection(id, peer, &address, &address).expect("taken"));
        }
        let id = ConnectionId::new_unchecked(handlers.len());
        let dialed =
            behaviour.handle_established_outbound_connection(id, one, &address, Endpoint::Dialer, PortUse::Reuse);
        handlers.push(dialed.expect("taken"));
        let of = |behaviour: &BlockPushBehaviour, peer| behaviour.peers.lock().known.get(&peer).map(Weak::strong_count);
        assert_eq!((of(&behaviour, one), of(&behaviour, other)), (Some(4), Some(1)));
        drop(handlers);
        assert_eq!((of(&behaviour, one), of(&behaviour, other)), (Some(0), Some(0)));
    }

    /// The longest index list there is passes; one position more does not.
    #[test]
    fn an_index_list_is_read_up_to_its_longest() {
        let read = |count: usize| {
            let request = BlockTxnsRequest { hash: B256::ZERO, indices: (0..count as u32).collect() };
            let mut wire = Vec::new();
            block_on(BlockTxnsCodec::default().write_request(&block_txns_protocol(), &mut wire, request.into())).expect("write");
            block_on(BlockTxnsCodec::default().read_request(&block_txns_protocol(), &mut wire.as_slice()))
        };
        assert_eq!(read(MAX_BLOCK_TXNS_INDICES).expect("read").message.indices.len(), MAX_BLOCK_TXNS_INDICES);
        assert!(read(MAX_BLOCK_TXNS_INDICES + 1).is_err());
    }
}
