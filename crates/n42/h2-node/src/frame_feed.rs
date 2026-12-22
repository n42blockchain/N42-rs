// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The L leg's frame feed (perf knob `N42_PERF_L=1`): how a voter receives
//! the frames its blocks will name, and fetches one it lacks.
//!
//! Topology: the flood (the gateway that assembles and attests frames)
//! sends every frame to node0's execution layer, as today, and the same
//! bytes to every validator's feed (`tx_flood --l-feed <addr,...>`): seven
//! extra sends per frame. Each validator admits the frame into its own
//! [`crate::frame_log::FrameLog`]. A frame a block names that is not here is
//! fetched from the peers' feeds (`N42_L_FETCH`), which serve their logs.
//!
//! # Wire
//!
//! The push is the transaction ingest's frame wire byte for byte
//! (`n42-tx-ingest`): `u32 header` (count, | `0x8000_0000` claims senders,
//! | `0x4000_0000` carries attestations), `count` x (`u32 len`, [20 bytes of
//! claimed sender], `len` bytes of EIP-2718), then the attestations
//! (`u8 n`, n x 96 bytes). The reply is `u32 accepted, u32 queued`, one per
//! frame in order, so the flood's ingest client reads it unchanged.
//!
//! A fetch is `u32 FETCH_BIT | n` (n <= [`MAX_FETCH`]) then n frame ids;
//! the answer is, per id, `u32 len` (0: not here) and the frame's bytes.
//!
//! A frame's id is the binary Merkle root over its transactions' hashes
//! ([`n42_tx_types::frame_root`]), computed here at admission; the record
//! keeps the frame's bytes as they came. Admission refuses an oversize or
//! malformed frame, and, when `N42_FRAME_GATEWAYS` is set, a frame without
//! the configured gateways' attestation of that root -- before anything is
//! appended.

use std::io::{BufReader, BufWriter, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use alloy_primitives::{keccak256, B256};
use tracing::{debug, info, warn};

use crate::frame_log::{Admitted, FrameLog};

/// The push header's bit for a frame that claims senders.
pub const FRAME_CLAIMS: u32 = 0x8000_0000;
/// The push header's bit for a frame that carries attestations.
pub const FRAME_ATTESTED: u32 = 0x4000_0000;
/// The header bit of a fetch request (free: a frame's count is bounded far
/// below it).
pub const FETCH_BIT: u32 = 0x2000_0000;
const COUNT_MASK: u32 = !(FRAME_CLAIMS | FRAME_ATTESTED | FETCH_BIT);
/// Most transactions a frame may carry (the ingest's bound).
pub const MAX_FRAME_TXS: u32 = 10_000;
/// Most bytes one transaction may take (the ingest's bound).
pub const MAX_TX_BYTES: u32 = 256 << 10;
/// Most bytes a frame may take (the ingest's bound).
pub const MAX_FRAME_BYTES: usize = 16 << 20;
/// Most ids one fetch may ask for.
pub const MAX_FETCH: u32 = 4096;
/// Connections served at once.
pub const MAX_CONNECTIONS: usize = 256;

/// The env naming this validator's feed address (`127.0.0.1:<port>`).
pub const FEED_ENV: &str = "N42_L_FEED";
/// The env naming the peers' feed addresses a missing frame is fetched
/// from, comma separated, tried in order.
pub const FETCH_ENV: &str = "N42_L_FETCH";
/// One port base for the whole fleet: validator `i`'s feed is
/// `127.0.0.1:<base + i>`, and, unless [`FETCH_ENV`] says otherwise, it
/// fetches from every other validator's (so a leg needs no per-node value).
pub const FEED_BASE_ENV: &str = "N42_L_FEED_BASE";
/// Lets the feed bind a non-loopback address.
pub const ALLOW_REMOTE_ENV: &str = "N42_L_FEED_ALLOW_REMOTE";

/// A frame read off the wire, checked for shape.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedFrame {
    /// The frame's id: the root over its transactions' hashes.
    pub id: B256,
    /// Its transactions.
    pub txs: usize,
    /// Its attestations.
    pub attestations: Vec<n42_tx_types::FrameAttestation>,
}

/// Why a frame was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FrameError {
    /// Not a frame of the ingest wire, or past its bounds.
    #[error("malformed frame: {0}")]
    Malformed(&'static str),
    /// Gateways are configured and this frame is not attested by enough of
    /// them.
    #[error("frame {0} is not attested by the configured gateways")]
    NotAttested(B256),
    /// The frame log is at its backlog cap (`N42_L_LOG_MAX_GB`): busy.
    #[error("the frame log is at its backlog cap: busy")]
    Busy,
    /// A fetched frame whose id is not the one asked for.
    #[error("fetched frame has id {got}, asked for {want}")]
    WrongId {
        /// Asked for.
        want: B256,
        /// Computed.
        got: B256,
    },
    /// The log refused.
    #[error("{0}")]
    Log(String),
}

/// Parses a whole frame (its header included) and computes its id.
pub fn parse_frame(bytes: &[u8]) -> Result<ParsedFrame, FrameError> {
    let (txs, attestations) = walk_frame(bytes)?;
    let hashes: Vec<B256> = txs.iter().map(|range| keccak256(&bytes[range.clone()])).collect();
    Ok(ParsedFrame { id: n42_tx_types::frame_root(&hashes), txs: txs.len(), attestations })
}

/// A frame's transactions' EIP-2718 bytes, in frame order.
pub fn frame_transactions(bytes: &[u8]) -> Result<Vec<&[u8]>, FrameError> {
    Ok(walk_frame(bytes)?.0.into_iter().map(|range| &bytes[range]).collect())
}

/// A frame's transactions (byte ranges) and attestations, checked for
/// shape.
#[allow(clippy::type_complexity)]
fn walk_frame(
    bytes: &[u8],
) -> Result<(Vec<std::ops::Range<usize>>, Vec<n42_tx_types::FrameAttestation>), FrameError> {
    let take = |at: &mut usize, n: usize| -> Result<std::ops::Range<usize>, FrameError> {
        let end = at.checked_add(n).filter(|end| *end <= bytes.len()).ok_or(FrameError::Malformed("short"))?;
        let range = *at..end;
        *at = end;
        Ok(range)
    };
    if bytes.len() > MAX_FRAME_BYTES {
        return Err(FrameError::Malformed("frame too large"));
    }
    let mut at = 0usize;
    let header = u32::from_le_bytes(bytes[take(&mut at, 4)?].try_into().expect("4 bytes"));
    if header & FETCH_BIT != 0 {
        return Err(FrameError::Malformed("a fetch header"));
    }
    let count = header & COUNT_MASK;
    if count == 0 || count > MAX_FRAME_TXS {
        return Err(FrameError::Malformed("count out of bounds"));
    }
    let claims = header & FRAME_CLAIMS != 0;
    let mut txs = Vec::with_capacity(count as usize);
    for _ in 0..count {
        let len = u32::from_le_bytes(bytes[take(&mut at, 4)?].try_into().expect("4 bytes"));
        if len == 0 || len > MAX_TX_BYTES {
            return Err(FrameError::Malformed("transaction length out of bounds"));
        }
        if claims {
            take(&mut at, 20)?;
        }
        txs.push(take(&mut at, len as usize)?);
    }
    let mut attestations = Vec::new();
    if header & FRAME_ATTESTED != 0 {
        let n = bytes[take(&mut at, 1)?][0] as usize;
        if n == 0 || n > n42_tx_types::MAX_FRAME_ATTESTATIONS {
            return Err(FrameError::Malformed("attestation count out of bounds"));
        }
        for _ in 0..n {
            let raw: [u8; n42_tx_types::FRAME_ATTESTATION_LEN] =
                bytes[take(&mut at, n42_tx_types::FRAME_ATTESTATION_LEN)?].try_into().expect("96 bytes");
            attestations.push(n42_tx_types::FrameAttestation::from_bytes(&raw));
        }
    }
    if at != bytes.len() {
        return Err(FrameError::Malformed("trailing bytes"));
    }
    Ok((txs, attestations))
}

/// What admission checks a frame's attestations against: the gateways and
/// the chain their signatures are for. `None`: no gateway configured, every
/// well-formed frame is admitted (a loopback bench feed).
pub type Gateways = Option<Arc<(n42_tx_types::FrameGateways, u64)>>;

/// Parses, checks and admits one frame's bytes. Returns its id and
/// transaction count.
pub fn admit_frame(log: &FrameLog, bytes: Vec<u8>, gateways: &Gateways) -> Result<(B256, usize, Admitted), FrameError> {
    admit_frame_as(log, bytes, gateways, false)
}

/// [`admit_frame`]; `named` admits past the backlog cap (a frame fetched
/// because a block names it).
fn admit_frame_as(log: &FrameLog, bytes: Vec<u8>, gateways: &Gateways, named: bool) -> Result<(B256, usize, Admitted), FrameError> {
    let parsed = parse_frame(&bytes)?;
    if let Some(gw) = gateways
        && !gw.0.check(gw.1, parsed.id, &parsed.attestations).attested
    {
        return Err(FrameError::NotAttested(parsed.id));
    }
    let admitted = if named { log.admit_named(parsed.id, bytes) } else { log.admit(parsed.id, bytes) };
    let admitted = admitted.map_err(|err| match err {
        crate::frame_log::FrameLogError::Busy { .. } => FrameError::Busy,
        err => FrameError::Log(err.to_string()),
    })?;
    Ok((parsed.id, parsed.txs, admitted))
}

/// Reads one frame's remaining bytes after its `header`, bounded by the
/// ingest's limits, into one buffer that starts with the header.
fn read_frame_body(reader: &mut impl Read, header: u32) -> std::io::Result<Vec<u8>> {
    let bad = |what: &str| std::io::Error::new(std::io::ErrorKind::InvalidData, what.to_owned());
    let count = header & COUNT_MASK;
    if count == 0 || count > MAX_FRAME_TXS {
        return Err(bad("frame count out of bounds"));
    }
    let claims = header & FRAME_CLAIMS != 0;
    let mut out = Vec::with_capacity(4 + count as usize * 140);
    out.extend_from_slice(&header.to_le_bytes());
    let mut word = [0u8; 4];
    for _ in 0..count {
        reader.read_exact(&mut word)?;
        let len = u32::from_le_bytes(word);
        if len == 0 || len > MAX_TX_BYTES {
            return Err(bad("transaction length out of bounds"));
        }
        out.extend_from_slice(&word);
        let extra = len as usize + if claims { 20 } else { 0 };
        if out.len() + extra > MAX_FRAME_BYTES {
            return Err(bad("frame too large"));
        }
        let start = out.len();
        out.resize(start + extra, 0);
        reader.read_exact(&mut out[start..])?;
    }
    if header & FRAME_ATTESTED != 0 {
        let mut n = [0u8; 1];
        reader.read_exact(&mut n)?;
        if n[0] == 0 || n[0] as usize > n42_tx_types::MAX_FRAME_ATTESTATIONS {
            return Err(bad("attestation count out of bounds"));
        }
        out.push(n[0]);
        let start = out.len();
        out.resize(start + n[0] as usize * n42_tx_types::FRAME_ATTESTATION_LEN, 0);
        reader.read_exact(&mut out[start..])?;
    }
    Ok(out)
}

/// This validator's feed address and its fetch peers, from
/// [`FEED_ENV`] / [`FEED_BASE_ENV`] and [`FETCH_ENV`]: an explicit feed
/// wins over the base; an explicit fetch list wins over the base's
/// default (every other validator's feed). This node's own feed is never a
/// fetch peer.
pub fn feed_and_peers(
    feed: Option<&str>,
    fetch: Option<&str>,
    base: Option<&str>,
    index: u32,
    validators: usize,
) -> Result<(SocketAddr, Vec<String>), String> {
    let base: Option<u16> = base
        .map(|b| b.trim().parse::<u16>().map_err(|err| format!("{FEED_BASE_ENV}={b:?}: {err}")))
        .transpose()?;
    let port_of = |i: usize| -> Result<u16, String> {
        base.and_then(|b| u16::try_from(i).ok().and_then(|i| b.checked_add(i)))
            .ok_or_else(|| format!("{FEED_BASE_ENV}: port out of range for validator {i}"))
    };
    let own: SocketAddr = match (feed, base) {
        (Some(feed), _) => feed.parse().map_err(|err| format!("{FEED_ENV}={feed}: {err}"))?,
        (None, Some(_)) => SocketAddr::from(([127, 0, 0, 1], port_of(index as usize)?)),
        (None, None) => return Err(format!("N42_PERF_L=1 needs {FEED_ENV}=<addr> or {FEED_BASE_ENV}=<port>")),
    };
    let peers: Vec<String> = match (fetch, base) {
        (Some(list), _) => list.split(',').map(str::trim).filter(|p| !p.is_empty()).map(str::to_owned).collect(),
        (None, Some(_)) => (0..validators)
            .filter(|i| *i != index as usize)
            .map(|i| port_of(i).map(|port| format!("127.0.0.1:{port}")))
            .collect::<Result<_, _>>()?,
        (None, None) => Vec::new(),
    };
    let own_text = own.to_string();
    Ok((own, peers.into_iter().filter(|p| *p != own_text).collect()))
}

/// Whether `addr` may be bound for the feed: loopback, unless
/// [`ALLOW_REMOTE_ENV`]` = 1`.
pub fn bind_refusal(addr: &SocketAddr, allow_remote: bool) -> Option<String> {
    (!addr.ip().is_loopback() && !allow_remote).then(|| {
        format!("{FEED_ENV}={addr}: the frame feed admits frames unauthenticated; bind loopback or set {ALLOW_REMOTE_ENV}=1")
    })
}

/// Serves the feed on `listener` (pushes and fetches) on its own threads.
pub fn spawn_server(listener: TcpListener, log: FrameLog, gateways: Gateways) -> std::io::Result<SocketAddr> {
    let addr = listener.local_addr()?;
    let live = Arc::new(AtomicUsize::new(0));
    std::thread::Builder::new().name("n42-l-feed".into()).spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { continue };
            if live.load(Ordering::Relaxed) >= MAX_CONNECTIONS {
                warn!(target: "n42.l", "frame feed: connection limit reached; refused");
                continue;
            }
            live.fetch_add(1, Ordering::Relaxed);
            let (log, gateways, live) = (log.clone(), gateways.clone(), Arc::clone(&live));
            let spawned = std::thread::Builder::new().name("n42-l-conn".into()).spawn(move || {
                let peer = stream.peer_addr().ok();
                if let Err(err) = serve_connection(stream, &log, &gateways) {
                    debug!(target: "n42.l", ?peer, %err, "frame feed connection ended");
                }
                live.fetch_sub(1, Ordering::Relaxed);
            });
            if spawned.is_err() {
                warn!(target: "n42.l", "frame feed: could not start a connection thread");
            }
        }
    })?;
    info!(target: "n42.l", %addr, "frame feed listening (pushes and fetches)");
    Ok(addr)
}

fn serve_connection(stream: TcpStream, log: &FrameLog, gateways: &Gateways) -> std::io::Result<()> {
    stream.set_nodelay(true)?;
    let mut reader = BufReader::with_capacity(1 << 20, stream.try_clone()?);
    let mut writer = BufWriter::with_capacity(64 << 10, stream);
    let mut word = [0u8; 4];
    loop {
        match reader.read_exact(&mut word) {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(err) => return Err(err),
        }
        let header = u32::from_le_bytes(word);
        if header & FETCH_BIT != 0 {
            let n = header & !FETCH_BIT;
            if n > MAX_FETCH {
                return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "fetch too large"));
            }
            let mut served = 0u64;
            let mut id = [0u8; 32];
            let mut ids = Vec::with_capacity(n as usize);
            for _ in 0..n {
                reader.read_exact(&mut id)?;
                ids.push(B256::from(id));
            }
            for id in &ids {
                match log.read(id) {
                    Some(bytes) => {
                        writer.write_all(&(bytes.len() as u32).to_le_bytes())?;
                        writer.write_all(&bytes)?;
                        served += bytes.len() as u64;
                    }
                    None => writer.write_all(&0u32.to_le_bytes())?,
                }
            }
            writer.flush()?;
            log.counters().fetch_out_bytes.fetch_add(served, Ordering::Relaxed);
            continue;
        }
        let bytes = read_frame_body(&mut reader, header)?;
        let len = bytes.len() as u64;
        log.counters().feed_in_bytes.fetch_add(len, Ordering::Relaxed);
        log.counters().feed_in_frames.fetch_add(1, Ordering::Relaxed);
        let accepted = match admit_frame(log, bytes, gateways) {
            Ok((_, txs, _)) => txs as u32,
            // Busy (the backlog cap): 0 accepted, so the flood keeps the
            // nonces and resends; counted and logged by the log itself.
            Err(FrameError::Busy) => 0,
            Err(err) => {
                log.counters().refused_frames.fetch_add(1, Ordering::Relaxed);
                debug!(target: "n42.l", %err, "frame feed: a frame refused");
                0
            }
        };
        writer.write_all(&accepted.to_le_bytes())?;
        writer.write_all(&(log.queued() as u32).to_le_bytes())?;
        writer.flush()?;
    }
}

/// Asks `addr` for `ids`; returns the frames it holds, as bytes.
pub fn fetch_frames(addr: &str, ids: &[B256], timeout: Duration) -> std::io::Result<Vec<(B256, Vec<u8>)>> {
    let mut got = Vec::new();
    for chunk in ids.chunks(MAX_FETCH as usize) {
        let stream = TcpStream::connect(addr)?;
        stream.set_nodelay(true)?;
        stream.set_read_timeout(Some(timeout))?;
        stream.set_write_timeout(Some(timeout))?;
        let mut request = Vec::with_capacity(4 + chunk.len() * 32);
        request.extend_from_slice(&(FETCH_BIT | chunk.len() as u32).to_le_bytes());
        for id in chunk {
            request.extend_from_slice(id.as_slice());
        }
        let mut writer = stream.try_clone()?;
        writer.write_all(&request)?;
        let mut reader = BufReader::with_capacity(1 << 20, stream);
        let mut word = [0u8; 4];
        for id in chunk {
            reader.read_exact(&mut word)?;
            let len = u32::from_le_bytes(word) as usize;
            if len == 0 {
                continue;
            }
            if len > MAX_FRAME_BYTES {
                return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "fetched frame too large"));
            }
            let mut bytes = vec![0u8; len];
            reader.read_exact(&mut bytes)?;
            got.push((*id, bytes));
        }
    }
    Ok(got)
}

/// What one fetch for a block came to.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FetchOutcome {
    /// Frames fetched and admitted.
    pub admitted: usize,
    /// Bytes fetched.
    pub bytes: u64,
    /// Frames no peer had (or that failed their check).
    pub still_missing: Vec<B256>,
}

/// Fetches `missing` from `peers` in order and admits each frame whose id
/// is the one asked for. Blocking.
pub fn fetch_and_admit(
    log: &FrameLog,
    peers: &[String],
    missing: &[B256],
    gateways: &Gateways,
    timeout: Duration,
) -> FetchOutcome {
    let mut want: Vec<B256> = missing.to_vec();
    let mut outcome = FetchOutcome::default();
    for peer in peers {
        if want.is_empty() {
            break;
        }
        let frames = match fetch_frames(peer, &want, timeout) {
            Ok(frames) => frames,
            Err(err) => {
                warn!(target: "n42.l", %peer, %err, wanted = want.len(), "frame fetch failed at a peer");
                continue;
            }
        };
        for (id, bytes) in frames {
            outcome.bytes += bytes.len() as u64;
            log.counters().fetch_in_bytes.fetch_add(bytes.len() as u64, Ordering::Relaxed);
            match parse_frame(&bytes) {
                Ok(parsed) if parsed.id != id => {
                    warn!(target: "n42.l", %peer, %id, got = %parsed.id, "a fetched frame is not the one asked for; dropped");
                    continue;
                }
                Ok(_) => {}
                Err(err) => {
                    warn!(target: "n42.l", %peer, %id, %err, "a fetched frame does not parse; dropped");
                    continue;
                }
            }
            match admit_frame_as(log, bytes, gateways, true) {
                Ok(_) => {
                    outcome.admitted += 1;
                    want.retain(|w| *w != id);
                }
                Err(err) => warn!(target: "n42.l", %peer, %id, %err, "a fetched frame was refused"),
            }
        }
    }
    outcome.still_missing = want;
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame_log::{FrameLogConfig, FrameStatus};

    /// A frame of the ingest wire: `txs` raw transactions, unattested.
    pub(crate) fn wire_frame(txs: &[Vec<u8>]) -> Vec<u8> {
        let mut out = (txs.len() as u32).to_le_bytes().to_vec();
        for tx in txs {
            out.extend_from_slice(&(tx.len() as u32).to_le_bytes());
            out.extend_from_slice(tx);
        }
        out
    }

    fn tmp(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("n42-l-feed-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn a_frame_parses_to_its_root_and_bad_shapes_are_refused() {
        let txs = vec![vec![1u8; 100], vec![2u8; 120], vec![3u8; 90]];
        let bytes = wire_frame(&txs);
        let parsed = parse_frame(&bytes).expect("parses");
        let hashes: Vec<B256> = txs.iter().map(keccak256).collect();
        assert_eq!(parsed.id, n42_tx_types::frame_root(&hashes));
        assert_eq!(parsed.txs, 3);
        assert!(parse_frame(&bytes[..bytes.len() - 1]).is_err(), "short");
        let mut trailing = bytes;
        trailing.push(0);
        assert!(parse_frame(&trailing).is_err(), "trailing");
        assert!(parse_frame(&0u32.to_le_bytes()).is_err(), "empty frame");
        assert!(parse_frame(&(FETCH_BIT | 1).to_le_bytes()).is_err(), "a fetch is not a frame");
    }

    #[test]
    fn an_attested_frame_is_admitted_and_an_unattested_one_refused_when_gateways_are_set() {
        let key = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
        let gateways: Gateways =
            Some(Arc::new((n42_tx_types::FrameGateways::new(vec![key.verifying_key()], 1), 4242)));
        let dir = tmp("attest");
        let (log, _) = FrameLog::open(&dir, FrameLogConfig::default()).expect("open");
        let txs = vec![vec![9u8; 64]];
        let plain = wire_frame(&txs);
        assert!(matches!(admit_frame(&log, plain.clone(), &gateways), Err(FrameError::NotAttested(_))));
        let root = parse_frame(&plain).expect("parses").id;
        let mut attested = plain;
        let header = u32::from_le_bytes(attested[..4].try_into().expect("4")) | FRAME_ATTESTED;
        attested[..4].copy_from_slice(&header.to_le_bytes());
        attested.push(1);
        attested.extend_from_slice(&n42_tx_types::FrameAttestation::sign(&key, 4242, root).to_bytes());
        let (id, _, admitted) = admit_frame(&log, attested, &gateways).expect("attested");
        assert_eq!(id, root);
        assert_eq!(admitted, Admitted::Queued);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The push wire end to end, then a fetch from a second log: the missing
    /// frame is fetched, checked by id, appended and made durable.
    #[test]
    fn a_pushed_frame_is_durable_and_a_peer_fetches_it() {
        let dir_a = tmp("push-a");
        let dir_b = tmp("push-b");
        let (a, _) = FrameLog::open(&dir_a, FrameLogConfig::default()).expect("a");
        let (b, _) = FrameLog::open(&dir_b, FrameLogConfig::default()).expect("b");
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = spawn_server(listener, a.clone(), None).expect("serve");
        let frame = wire_frame(&[vec![5u8; 80], vec![6u8; 80]]);
        let id = parse_frame(&frame).expect("parses").id;
        let mut conn = TcpStream::connect(addr).expect("connect");
        conn.write_all(&frame).expect("push");
        let mut reply = [0u8; 8];
        conn.read_exact(&mut reply).expect("reply");
        assert_eq!(u32::from_le_bytes(reply[..4].try_into().expect("4")), 2, "accepted");
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while a.status(&id) != FrameStatus::Durable {
            assert!(std::time::Instant::now() < deadline, "durable in time");
            std::thread::sleep(Duration::from_millis(2));
        }
        assert_eq!(b.status(&id), FrameStatus::Missing);
        let other = B256::repeat_byte(0x44);
        let outcome = fetch_and_admit(&b, &[addr.to_string()], &[id, other], &None, Duration::from_secs(5));
        assert_eq!(outcome.admitted, 1);
        assert_eq!(outcome.still_missing, vec![other]);
        while b.status(&id) != FrameStatus::Durable {
            assert!(std::time::Instant::now() < deadline, "fetched frame durable in time");
            std::thread::sleep(Duration::from_millis(2));
        }
        assert_eq!(b.read(&id).as_deref(), Some(frame.as_slice()));
        let _ = std::fs::remove_dir_all(&dir_a);
        let _ = std::fs::remove_dir_all(&dir_b);
    }

    #[test]
    fn the_feed_and_its_peers_come_from_one_base_or_explicit_values() {
        let (own, peers) = feed_and_peers(None, None, Some("19000"), 2, 4).expect("base");
        assert_eq!(own.to_string(), "127.0.0.1:19002");
        assert_eq!(peers, vec!["127.0.0.1:19000", "127.0.0.1:19001", "127.0.0.1:19003"]);
        let (own, peers) =
            feed_and_peers(Some("127.0.0.1:7000"), Some("127.0.0.1:7000,127.0.0.1:7001"), None, 0, 4).expect("explicit");
        assert_eq!(own.to_string(), "127.0.0.1:7000");
        assert_eq!(peers, vec!["127.0.0.1:7001"], "never itself");
        let (_, peers) = feed_and_peers(None, Some("127.0.0.1:9"), Some("19000"), 0, 7).expect("fetch wins");
        assert_eq!(peers, vec!["127.0.0.1:9"]);
        assert!(feed_and_peers(None, None, None, 0, 7).is_err(), "no feed");
        assert!(feed_and_peers(None, None, Some("65535"), 1, 7).is_err(), "port overflow");
        assert!(feed_and_peers(None, None, Some("x"), 0, 7).is_err());
    }

    #[test]
    fn the_feed_binds_loopback_unless_allowed() {
        assert!(bind_refusal(&"127.0.0.1:1".parse().expect("addr"), false).is_none());
        assert!(bind_refusal(&"10.0.0.1:1".parse().expect("addr"), false).is_some());
        assert!(bind_refusal(&"10.0.0.1:1".parse().expect("addr"), true).is_none());
    }
}
