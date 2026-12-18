// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! PROTOTYPE (branch `proto/gossip-backpressure-rs`, not for main until the
//! coordinator rules on the spec): G1 Option A, a per-peer gossip flood guard
//! below gossipsub, ported from n42-26 `119f4a43`
//! (`crates/n42-network/src/gossip_backpressure.rs`). Off by default: with
//! every knob unset the router, the transport and the wire are what they were.
//!
//! gossipsub 0.50.1 sends IDONTWANT and marks a message seen before the
//! application sees it (`behaviour.rs:1960`, `:1992`), so a budget in the
//! application would be a drop after the seen mark. Two layers sit below it:
//!
//! - **Layer 1, stream backpressure** ([`ThrottledMuxer`], [`Throttled`]):
//!   every connection's muxer is wrapped; an inbound substream whose
//!   multistream-select negotiation ends in `/meshsub/` is read through a
//!   byte token bucket keyed by the remote's `PeerId` (shared by all its
//!   connections and substreams). Over budget a read returns `Pending` and
//!   wakes when tokens are back: nothing is dropped or marked seen, the
//!   peer's frames wait in yamux and its sender feels flow control. The class
//!   comes only from the protocol line THIS side (the listener) echoes, so
//!   neither `na` padding nor an `ls` reply can make a gossip stream escape
//!   (n42-26 review B3). Other substreams are never throttled.
//! - **Layer 2, an exact per-message budget** ([`BudgetTransform`],
//!   [`PeerTagged`]): gossipsub runs `DataTransform::inbound_transform`
//!   (`behaviour.rs:1941`) before IDONTWANT and the seen mark, and an `Err`
//!   there makes no seen mark and sends no IDONTWANT, so another peer's copy
//!   of the same message is still taken. The transform is not told the
//!   sender, so [`PeerTagged`] records the peer of each handler event (one
//!   event is one RPC from one peer) before it delegates. Only the consensus
//!   topics are budgeted (`hotstuff_consensus` and the v4 topic); blocks,
//!   transactions and mobile topics never are.
//! - **Own-signed lane** ([`OwnLane`]): once a peer's relay bucket is empty,
//!   a message whose signer equals the validator index mapped to that peer
//!   (`--peer <index>=<multiaddr>`) is charged to a small bucket of its own,
//!   at most once per (kind, view). The map moves budget only, never
//!   validity; without it every message uses the relay lane.
//! - **Local delivery**: an over-budget message is not lost, it is handed to
//!   the node under the id `n42-local-over-budget/<router id>` and only its
//!   forward is refused. A later router copy of it is settled with the
//!   node's verdict and not delivered again (review B1); one that arrives
//!   before the verdict is parked, and reported `Ignore` if the verdict never
//!   comes, so gossipsub never holds an unreported message.
//!
//! Peer scoring is off in rs (`Behaviour::new` without `with_peer_score`), so
//! n42-26's weight-0 scoring block has no counterpart here.

use std::collections::{HashMap, HashSet, VecDeque};
use std::io;
use std::pin::Pin;
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use futures::{AsyncRead, AsyncWrite};
use libp2p::core::muxing::{StreamMuxer, StreamMuxerEvent};
use libp2p::core::transport::PortUse;
use libp2p::core::Endpoint;
use libp2p::gossipsub;
use libp2p::swarm::{
    ConnectionDenied, ConnectionId, FromSwarm, NetworkBehaviour, THandler, THandlerInEvent, THandlerOutEvent,
    ToSwarm,
};
use libp2p::{Multiaddr, PeerId};

/// Counter: consensus messages over the per-peer budget (forward refused).
pub const METRIC_OVER_BUDGET_TOTAL: &str = "n42_gossip_over_budget_total";
/// Counter: over-budget messages handed to the node on the local path.
pub const METRIC_LOCAL_DELIVERED_TOTAL: &str = "n42_gossip_over_budget_local_delivered_total";
/// Counter: over-budget messages carried over past the local queue's mark
/// (kept, never dropped).
pub const METRIC_LOCAL_FULL_TOTAL: &str = "n42_gossip_over_budget_local_full_total";
/// Counter: router copies settled with the local copy's verdict.
pub const METRIC_ROUTER_COPY_SETTLED_TOTAL: &str = "n42_gossip_over_budget_router_copy_settled_total";
/// Counter: parked router copies reported `Ignore` because no verdict came.
pub const METRIC_PARKED_EXPIRED_TOTAL: &str = "n42_gossip_over_budget_parked_expired_total";
/// Counter: messages charged to the own-signed lane.
pub const METRIC_OWN_LANE_TOTAL: &str = "n42_gossip_own_lane_total";
/// Histogram: how long a throttled gossip read waited, in milliseconds.
pub const METRIC_BACKPRESSURE_WAIT_MS: &str = "n42_gossip_backpressure_wait_ms";

// ---------------------------------------------------------------------------
// Rates and buckets
// ---------------------------------------------------------------------------

/// A token-bucket rate: refill per second and bucket size, in bytes
/// (layer 1) or messages (layer 2 and the own lane).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Rate {
    /// Tokens added per second.
    pub per_sec: f64,
    /// Bucket size: the burst admitted at once.
    pub burst: f64,
}

impl FromStr for Rate {
    type Err = String;

    /// `<per second>:<burst>`, both positive, burst at least 1.
    fn from_str(raw: &str) -> Result<Self, String> {
        let (rate, burst) = raw.split_once(':').ok_or_else(|| format!("{raw}: expected <per second>:<burst>"))?;
        let rate = Self {
            per_sec: rate.trim().parse().map_err(|e| format!("{raw}: rate: {e}"))?,
            burst: burst.trim().parse().map_err(|e| format!("{raw}: burst: {e}"))?,
        };
        if !(rate.per_sec.is_finite() && rate.per_sec > 0.0 && rate.burst.is_finite() && rate.burst >= 1.0) {
            return Err(format!("{raw}: the rate must be > 0 and the burst >= 1"));
        }
        Ok(rate)
    }
}

/// The flood guard's knobs, all off by default (`h2_validator
/// --p2p.gossip-backpressure`, `--p2p.gossip-msg-budget`,
/// `--p2p.gossip-own-budget`).
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct GossipBudgetConfig {
    /// Layer 1: bytes per second and burst bytes on each peer's inbound
    /// gossipsub substream. `None`: the transport is built as before.
    pub backpressure: Option<Rate>,
    /// Layer 2: consensus messages per second and burst per peer (the relay
    /// lane). `None`: the transform is the identity.
    pub messages: Option<Rate>,
    /// The own-signed lane per peer; needs [`Self::messages`] and a
    /// peer -> index map to do anything.
    pub own: Option<Rate>,
}

impl GossipBudgetConfig {
    /// Whether every layer is off.
    pub const fn is_off(&self) -> bool {
        self.backpressure.is_none() && self.messages.is_none() && self.own.is_none()
    }

    /// Refuses a combination that would silently do nothing: an own lane
    /// without the message budget it falls back from.
    pub fn validate(&self) -> Result<(), String> {
        if self.own.is_some() && self.messages.is_none() {
            return Err("the own-signed lane (--p2p.gossip-own-budget) needs --p2p.gossip-msg-budget".to_owned());
        }
        Ok(())
    }
}

/// Reads are granted in chunks of at least this many bytes (or the whole
/// burst, if smaller), so a slow bucket does not produce one-byte reads.
const MIN_GRANT: usize = 1024;
/// Buckets idle this long are dropped once the table grows past
/// [`BUCKET_TABLE_SOFT_CAP`] (peer churn without an allowlist).
const BUCKET_IDLE: Duration = Duration::from_secs(60);
const BUCKET_TABLE_SOFT_CAP: usize = 1024;
/// How often a paused stream looks again.
const PAUSE_POLL: Duration = Duration::from_millis(2);

#[derive(Debug)]
struct Bucket {
    tokens: f64,
    at: Instant,
    waiting_since: Option<Instant>,
    longest_wait: Duration,
}

/// The token buckets of all peers for one lane, shared by every connection.
#[derive(Debug, Clone)]
pub struct Buckets {
    rate: Rate,
    peers: Arc<Mutex<HashMap<PeerId, Bucket>>>,
    /// Peers whose inbound gossip stream is paused whatever their tokens:
    /// the verify-before-forward guard's backlog of their over-budget
    /// copies is full (P1, [`crate::vbf::LOCAL_BACKLOG_PAUSE`]).
    paused: Arc<Mutex<HashSet<PeerId>>>,
}

pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl Buckets {
    /// Empty buckets at `rate`; a peer's bucket starts full.
    pub fn new(rate: Rate) -> Self {
        Self { rate, peers: Arc::default(), paused: Arc::default() }
    }

    /// Pauses `peer`'s inbound gossip stream until [`Self::resume`]. Only
    /// that substream: its other protocols and the connection's yamux
    /// frames are read as before.
    pub fn pause(&self, peer: PeerId) {
        lock(&self.paused).insert(peer);
    }

    /// Lifts [`Self::pause`].
    pub fn resume(&self, peer: &PeerId) {
        lock(&self.paused).remove(peer);
    }

    /// Whether `peer`'s inbound gossip stream is paused.
    pub fn is_paused(&self, peer: &PeerId) -> bool {
        lock(&self.paused).contains(peer)
    }

    /// Runs `f` on `peer`'s bucket, refilled to `now`.
    fn with<R>(&self, peer: &PeerId, now: Instant, f: impl FnOnce(&mut Bucket, Rate) -> R) -> R {
        let mut peers = lock(&self.peers);
        if !peers.contains_key(peer) && peers.len() >= BUCKET_TABLE_SOFT_CAP {
            peers.retain(|_, b| now.saturating_duration_since(b.at) < BUCKET_IDLE);
        }
        let rate = self.rate;
        let bucket = peers.entry(*peer).or_insert(Bucket {
            tokens: rate.burst,
            at: now,
            waiting_since: None,
            longest_wait: Duration::ZERO,
        });
        let elapsed = now.saturating_duration_since(bucket.at).as_secs_f64();
        bucket.tokens = elapsed.mul_add(rate.per_sec, bucket.tokens).min(rate.burst);
        bucket.at = now;
        f(bucket, rate)
    }

    /// How many bytes `peer` may read now (at most `want`), or how long
    /// until a minimum grant is available. `want == 0` is granted 0.
    fn grant(&self, peer: &PeerId, want: usize, now: Instant) -> Result<usize, Duration> {
        if want == 0 {
            return Ok(0);
        }
        self.with(peer, now, |bucket, rate| {
            let need = want.min(MIN_GRANT).min(rate.burst as usize).max(1) as f64;
            if bucket.tokens >= need {
                if let Some(since) = bucket.waiting_since.take() {
                    let waited = now.saturating_duration_since(since);
                    bucket.longest_wait = bucket.longest_wait.max(waited);
                    metrics::histogram!(METRIC_BACKPRESSURE_WAIT_MS).record(waited.as_secs_f64() * 1000.0);
                }
                Ok(want.min(bucket.tokens as usize))
            } else {
                bucket.waiting_since.get_or_insert(now);
                let missing = need - bucket.tokens;
                Err(Duration::from_secs_f64(missing / rate.per_sec).max(Duration::from_millis(1)))
            }
        })
    }

    /// Charges `amount` tokens read (after a [`Self::grant`], or before the
    /// stream was classified); the bucket may go negative and refills.
    fn debit(&self, peer: &PeerId, amount: usize) {
        if amount == 0 {
            return;
        }
        self.with(peer, Instant::now(), |bucket, _| bucket.tokens -= amount as f64);
    }

    /// Takes one token for `peer` under a single lock; false when empty.
    fn try_take(&self, peer: &PeerId, now: Instant) -> bool {
        self.with(peer, now, |bucket, _| {
            if bucket.tokens >= 1.0 {
                bucket.tokens -= 1.0;
                true
            } else {
                false
            }
        })
    }

    /// The longest single read wait `peer` has seen.
    pub fn longest_wait(&self, peer: &PeerId) -> Duration {
        lock(&self.peers).get(peer).map_or(Duration::ZERO, |b| b.longest_wait)
    }
}

// ---------------------------------------------------------------------------
// Layer 1: backpressure on the inbound gossipsub substream
// ---------------------------------------------------------------------------

const MESHSUB: &[u8] = b"/meshsub/";
const MULTISTREAM: &[u8] = b"/multistream/1.0.0";

/// An unsigned LEB128 length prefix (multistream-select framing): the value
/// and the bytes it took, or `None` when incomplete or malformed.
fn read_uvarint(data: &[u8]) -> Option<(usize, usize)> {
    let mut value = 0usize;
    for (i, byte) in data.iter().take(9).enumerate() {
        value |= usize::from(byte & 0x7f) << (7 * i);
        if byte & 0x80 == 0 {
            return Some((value, i + 1));
        }
    }
    None
}

/// A connection's muxer whose inbound gossipsub substream is throttled.
pub struct ThrottledMuxer<M> {
    inner: M,
    peer: PeerId,
    buckets: Buckets,
}

impl<M> std::fmt::Debug for ThrottledMuxer<M> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ThrottledMuxer").field("peer", &self.peer).finish_non_exhaustive()
    }
}

impl<M> ThrottledMuxer<M> {
    /// Wraps `inner`, the muxer of a connection to `peer`.
    pub const fn new(inner: M, peer: PeerId, buckets: Buckets) -> Self {
        Self { inner, peer, buckets }
    }
}

impl<M> StreamMuxer for ThrottledMuxer<M>
where
    M: StreamMuxer + Unpin,
    M::Substream: Unpin,
{
    type Substream = Throttled<M::Substream>;
    type Error = M::Error;

    fn poll_inbound(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<Self::Substream, Self::Error>> {
        let this = &mut *self;
        Pin::new(&mut this.inner)
            .poll_inbound(cx)
            .map_ok(|inner| Throttled::new(inner, Some((this.peer, this.buckets.clone()))))
    }

    fn poll_outbound(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<Self::Substream, Self::Error>> {
        Pin::new(&mut self.inner).poll_outbound(cx).map_ok(|inner| Throttled::new(inner, None))
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Pin::new(&mut self.inner).poll_close(cx)
    }

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<StreamMuxerEvent, Self::Error>> {
        Pin::new(&mut self.inner).poll(cx)
    }
}

/// The transport `SwarmBuilder::with_tcp(Default::default(), noise, yamux)`
/// builds (TCP, V1Lazy, Noise, `yamux`), with every connection's muxer
/// wrapped in a [`ThrottledMuxer`] reading through `buckets`.
pub fn throttled_tcp(
    key: &libp2p::identity::Keypair,
    buckets: Buckets,
    yamux: libp2p::yamux::Config,
) -> Result<
    libp2p::core::transport::Boxed<(PeerId, libp2p::core::muxing::StreamMuxerBox)>,
    Box<dyn std::error::Error + Send + Sync>,
> {
    use libp2p::Transport as _;
    Ok(libp2p::tcp::tokio::Transport::new(libp2p::tcp::Config::default())
        .upgrade(libp2p::core::upgrade::Version::V1Lazy)
        .authenticate(libp2p::noise::Config::new(key)?)
        .multiplex(yamux)
        .map(move |(peer, muxer), _| {
            (peer, libp2p::core::muxing::StreamMuxerBox::new(ThrottledMuxer::new(muxer, peer, buckets.clone())))
        })
        .boxed())
}

#[derive(Debug)]
enum Mode {
    /// Inbound, protocol not settled yet: the bytes this side wrote and has
    /// not parsed (multistream-select replies), and the bytes read meanwhile.
    Sniffing { written: Vec<u8>, read: usize },
    /// Inbound gossipsub: every read goes through the peer's bucket.
    Gossip,
    /// Outbound, or inbound of another protocol: untouched.
    Plain,
}

/// A substream; reads of an inbound gossipsub substream are throttled.
pub struct Throttled<S> {
    inner: S,
    mode: Mode,
    owner: Option<(PeerId, Buckets)>,
    sleep: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl<S> std::fmt::Debug for Throttled<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Throttled").field("mode", &self.mode).finish_non_exhaustive()
    }
}

impl<S> Throttled<S> {
    fn new(inner: S, owner: Option<(PeerId, Buckets)>) -> Self {
        let mode = if owner.is_some() { Mode::Sniffing { written: Vec::new(), read: 0 } } else { Mode::Plain };
        Self { inner, mode, owner, sleep: None }
    }

    /// Classifies the substream by what THIS side (the listener) wrote
    /// during multistream-select. The listener writes four kinds of line:
    /// the header, `na` for a refused proposal, an `ls` list, and the echo
    /// of the one protocol it accepts. Only the echo starts with `/`, holds
    /// no inner newline and is not the header, so the first such line is the
    /// negotiated protocol whatever the dialer sent before it.
    fn sniff_written(&mut self, wrote: &[u8]) {
        let Mode::Sniffing { written, read } = &mut self.mode else {
            return;
        };
        written.extend_from_slice(wrote);
        loop {
            let Some((len, prefix)) = read_uvarint(written) else {
                return;
            };
            let Some(end) = prefix.checked_add(len) else {
                self.mode = Mode::Plain;
                return;
            };
            let Some(line) = written.get(prefix..end) else {
                return;
            };
            let line = line.strip_suffix(b"\n").unwrap_or(line);
            if line == MULTISTREAM || !line.starts_with(b"/") || line.contains(&b'\n') {
                written.drain(..end);
                continue;
            }
            let read_meanwhile = *read;
            if line.starts_with(MESHSUB) {
                // The dialer's bytes read before the class was known are
                // charged now (V1Lazy sends data with its proposal).
                if let Some((peer, buckets)) = &self.owner {
                    buckets.debit(peer, read_meanwhile);
                }
                self.mode = Mode::Gossip;
            } else {
                self.mode = Mode::Plain;
            }
            return;
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Throttled<S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        let mut limit = buf.len();
        if let (Mode::Gossip, Some((peer, buckets))) = (&this.mode, &this.owner) {
            loop {
                if let Some(sleep) = this.sleep.as_mut() {
                    if sleep.as_mut().poll(cx).is_pending() {
                        return Poll::Pending;
                    }
                    this.sleep = None;
                }
                if buckets.is_paused(peer) {
                    this.sleep = Some(Box::pin(tokio::time::sleep(PAUSE_POLL)));
                    continue;
                }
                match buckets.grant(peer, buf.len(), Instant::now()) {
                    Ok(granted) => {
                        limit = granted;
                        break;
                    }
                    // Polled at the top of the loop, which registers the wake.
                    Err(wait) => this.sleep = Some(Box::pin(tokio::time::sleep(wait))),
                }
            }
        }
        let read = match Pin::new(&mut this.inner).poll_read(cx, &mut buf[..limit]) {
            Poll::Ready(Ok(read)) => read,
            other => return other,
        };
        match (&mut this.mode, &this.owner) {
            (Mode::Gossip, Some((peer, buckets))) => buckets.debit(peer, read),
            (Mode::Sniffing { read: meanwhile, .. }, _) => *meanwhile = meanwhile.saturating_add(read),
            _ => {}
        }
        Poll::Ready(Ok(read))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Throttled<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        let polled = Pin::new(&mut this.inner).poll_write(cx, buf);
        if let (Poll::Ready(Ok(wrote)), Mode::Sniffing { .. }) = (&polled, &this.mode) {
            this.sniff_written(&buf[..*wrote]);
        }
        polled
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_close(cx)
    }
}

// ---------------------------------------------------------------------------
// Layer 2: the exact per-message budget before the seen mark
// ---------------------------------------------------------------------------

/// Over-budget messages held for local delivery past which each further one
/// is counted as carried over (P1: never dropped; the memory bound is layer
/// 1 and, with the verify-before-forward guard, its backlog pause).
const LOCAL_DELIVERY_MARK: usize = 4096;

/// Prefix of the id under which an over-budget message is delivered
/// locally; the router's id follows it.
pub const LOCAL_ID_PREFIX: &[u8] = b"n42-local-over-budget/";

/// Hard cap on remembered ids, whatever the TTL.
const SEEN_CAP: usize = 1 << 20;

/// (kind, view) pairs remembered per peer for the own lane.
const OWN_CHARGED_CAP: usize = 256;

/// What the own lane reads from a consensus message body without decoding
/// its signature or certificates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct OwnKey {
    /// Message kind, namespaced per topic by the reader (the lane charges a
    /// (kind, view) once per peer).
    pub kind: u8,
    /// The message's view.
    pub view: u64,
    /// The single signer's validator index.
    pub signer: u32,
}

/// Reads an [`OwnKey`] from `(topic, data)`; `None` when the message has no
/// single signer or does not parse.
pub type SignerOf = Arc<dyn Fn(&gossipsub::TopicHash, &[u8]) -> Option<OwnKey> + Send + Sync>;

/// The own-signed lane (coordinator ruling 2026-12-17).
#[derive(Clone)]
pub struct OwnLane {
    /// The body reader.
    pub signer_of: SignerOf,
    /// The validator index each configured peer runs (`--peer <i>=<addr>`).
    pub index_of: HashMap<PeerId, u32>,
    /// Per-peer rate of the lane.
    pub rate: Rate,
}

impl std::fmt::Debug for OwnLane {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OwnLane").field("index_of", &self.index_of).field("rate", &self.rate).finish_non_exhaustive()
    }
}

/// Per peer: the (kind, view) pairs charged, as a set and in FIFO order.
type Charged = (HashSet<(u8, u64)>, VecDeque<(u8, u64)>);

struct OwnLaneState {
    signer_of: SignerOf,
    index_of: HashMap<PeerId, u32>,
    buckets: Buckets,
    charged: HashMap<PeerId, Charged>,
}

/// What the flood guard did, readable from outside the swarm task.
#[derive(Debug, Default)]
pub struct BudgetStats {
    /// Consensus messages over budget (forward refused).
    pub over_budget: AtomicU64,
    /// Of those, handed to the node on the local path.
    pub local_delivered: AtomicU64,
    /// Of those, skipped because the node already had the id.
    pub local_known: AtomicU64,
    /// Of those, queued past the local queue's mark: carried over to later
    /// polls, never dropped (P1).
    pub local_full: AtomicU64,
    /// Router copies settled with the local copy's verdict.
    pub router_copy_settled: AtomicU64,
    /// Router copies parked until the local verdict comes.
    pub parked: AtomicU64,
    /// Parked router copies reported `Ignore` because no verdict came.
    pub parked_expired: AtomicU64,
    /// Messages charged to the own-signed lane.
    pub own_lane: AtomicU64,
}

impl BudgetStats {
    fn bump(counter: &AtomicU64, metric: &'static str) {
        counter.fetch_add(1, Ordering::Relaxed);
        metrics::counter!(metric).increment(1);
    }
}

type Overflow = Arc<Mutex<VecDeque<(PeerId, gossipsub::Message)>>>;

/// The gossipsub inbound transform with the per-peer message budget.
#[derive(Clone)]
pub struct BudgetTransform {
    current: Arc<Mutex<Option<PeerId>>>,
    relay: Option<Buckets>,
    /// The budgeted topics: consensus only.
    topics: Arc<HashSet<gossipsub::TopicHash>>,
    own: Option<Arc<Mutex<OwnLaneState>>>,
    overflow: Overflow,
    stats: Arc<BudgetStats>,
}

impl std::fmt::Debug for BudgetTransform {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BudgetTransform")
            .field("relay", &self.relay)
            .field("topics", &self.topics)
            .field("own", &self.own.is_some())
            .finish_non_exhaustive()
    }
}

impl BudgetTransform {
    /// `relay`: the per-peer message rate (`None` = the identity transform);
    /// `topics`: the only topics charged; `own`: the own-signed lane, used
    /// only with a relay rate.
    pub fn new(
        relay: Option<Rate>,
        topics: impl IntoIterator<Item = gossipsub::TopicHash>,
        own: Option<OwnLane>,
    ) -> Self {
        let own = relay.and(own).map(|lane| {
            Arc::new(Mutex::new(OwnLaneState {
                signer_of: lane.signer_of,
                index_of: lane.index_of,
                buckets: Buckets::new(lane.rate),
                charged: HashMap::new(),
            }))
        });
        Self {
            current: Arc::default(),
            relay: relay.map(Buckets::new),
            topics: Arc::new(topics.into_iter().collect()),
            own,
            overflow: Arc::default(),
            stats: Arc::default(),
        }
    }

    /// The identity transform: every knob off.
    pub fn off() -> Self {
        Self::new(None, [], None)
    }

    /// Whether the message budget is on.
    pub const fn is_on(&self) -> bool {
        self.relay.is_some()
    }

    /// Charges one message from `peer` to its own lane if it is one of the
    /// peer's own (signer == mapped index), the first of its (kind, view),
    /// and the lane has room.
    fn own_lane_takes(&self, peer: &PeerId, message: &gossipsub::Message, now: Instant) -> bool {
        let Some(own) = &self.own else {
            return false;
        };
        let mut lane = lock(own);
        let Some(index) = lane.index_of.get(peer).copied() else {
            return false;
        };
        let Some(key) = (lane.signer_of)(&message.topic, &message.data) else {
            return false;
        };
        if key.signer != index {
            return false;
        }
        let pair = (key.kind, key.view);
        if lane.charged.get(peer).is_some_and(|(set, _)| set.contains(&pair)) {
            return false;
        }
        if !lane.buckets.try_take(peer, now) {
            return false;
        }
        let (set, order) = lane.charged.entry(*peer).or_default();
        set.insert(pair);
        order.push_back(pair);
        if order.len() > OWN_CHARGED_CAP
            && let Some(old) = order.pop_front()
        {
            set.remove(&old);
        }
        BudgetStats::bump(&self.stats.own_lane, METRIC_OWN_LANE_TOTAL);
        true
    }
}

impl gossipsub::DataTransform for BudgetTransform {
    fn inbound_transform(&self, raw: gossipsub::RawMessage) -> Result<gossipsub::Message, io::Error> {
        let message = gossipsub::Message {
            source: raw.source,
            data: raw.data,
            sequence_number: raw.sequence_number,
            topic: raw.topic,
        };
        let Some(relay) = &self.relay else {
            return Ok(message);
        };
        if !self.topics.contains(&message.topic) {
            return Ok(message);
        }
        let Some(peer) = *lock(&self.current) else {
            return Ok(message);
        };
        // The relay bucket first: no body read while it has room.
        let now = Instant::now();
        if relay.try_take(&peer, now) || self.own_lane_takes(&peer, &message, now) {
            return Ok(message);
        }
        BudgetStats::bump(&self.stats.over_budget, METRIC_OVER_BUDGET_TOTAL);
        let mut overflow = lock(&self.overflow);
        if overflow.len() >= LOCAL_DELIVERY_MARK {
            BudgetStats::bump(&self.stats.local_full, METRIC_LOCAL_FULL_TOTAL);
        }
        overflow.push_back((peer, message));
        Err(io::Error::other("n42 per-peer gossip budget exceeded"))
    }

    fn outbound_transform(&self, _topic: &gossipsub::TopicHash, data: Vec<u8>) -> Result<Vec<u8>, io::Error> {
        Ok(data)
    }
}

type Inner = gossipsub::Behaviour<BudgetTransform>;

/// gossipsub, told the sender of each RPC before it handles it, with the
/// local delivery of over-budget messages. With the message budget off it
/// only delegates.
pub struct PeerTagged {
    inner: Inner,
    on: bool,
    current: Arc<Mutex<Option<PeerId>>>,
    overflow: Overflow,
    stats: Arc<BudgetStats>,
    /// The router's message-id function and seen TTL.
    config: gossipsub::Config,
    /// Ids this node published or had delivered, for the router's seen TTL:
    /// the local path runs before the router's own seen check.
    seen: HashSet<gossipsub::MessageId>,
    /// Ids delivered on the local path, with the node's verdict once
    /// reported.
    local: HashMap<gossipsub::MessageId, Option<gossipsub::MessageAcceptance>>,
    /// Expiry order of `seen` and `local`.
    order: VecDeque<(Instant, gossipsub::MessageId)>,
    /// Router copies of locally delivered messages whose verdict has not come
    /// yet: their source and deadline.
    parked: HashMap<gossipsub::MessageId, (PeerId, Instant)>,
    /// Expiry order of `parked`.
    parked_order: VecDeque<(Instant, gossipsub::MessageId)>,
    /// How long a router copy waits for the local verdict before it is
    /// reported `Ignore`: the router's mcache window, after which a report
    /// cannot forward it anyway.
    park_ttl: Duration,
    park_timer: Option<Pin<Box<tokio::time::Sleep>>>,
    /// The verify-before-forward guard is on: a router copy of a locally
    /// delivered id goes to the node like any other (the guard judges it),
    /// never settled with or parked behind the local copy.
    guard: bool,
}

impl std::fmt::Debug for PeerTagged {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PeerTagged")
            .field("on", &self.on)
            .field("seen", &self.seen.len())
            .field("parked", &self.parked.len())
            .finish_non_exhaustive()
    }
}

impl PeerTagged {
    /// gossipsub with `transform` as its inbound transform.
    pub fn new(
        authenticity: gossipsub::MessageAuthenticity,
        config: gossipsub::Config,
        transform: BudgetTransform,
    ) -> Result<Self, &'static str> {
        let on = transform.is_on();
        let current = transform.current.clone();
        let overflow = transform.overflow.clone();
        let stats = transform.stats.clone();
        let park_ttl = config.heartbeat_interval().saturating_mul(config.history_length().max(1) as u32);
        Ok(Self {
            inner: gossipsub::Behaviour::new_with_transform(authenticity, config.clone(), transform)?,
            on,
            current,
            overflow,
            stats,
            config,
            seen: HashSet::new(),
            local: HashMap::new(),
            order: VecDeque::new(),
            parked: HashMap::new(),
            parked_order: VecDeque::new(),
            park_ttl,
            park_timer: None,
            guard: false,
        })
    }

    /// Whether the message budget is on.
    pub const fn is_on(&self) -> bool {
        self.on
    }

    /// The guard's counters.
    pub fn stats(&self) -> Arc<BudgetStats> {
        self.stats.clone()
    }

    /// Turns the guard mode on or off (see the `guard` field).
    pub const fn set_guard(&mut self, on: bool) {
        self.guard = on;
    }

    /// Whether `id` was handed to the node on the local (over-budget) path
    /// and is still remembered.
    pub fn delivered_locally(&self, id: &gossipsub::MessageId) -> bool {
        self.local.contains_key(id)
    }

    /// Overrides how long a router copy waits for the local verdict.
    pub const fn set_park_ttl(&mut self, ttl: Duration) {
        self.park_ttl = ttl;
    }

    /// `gossipsub::Behaviour::publish`, remembering the id so a copy handed
    /// back by an over-budget peer is not delivered locally.
    pub fn publish(
        &mut self,
        topic: impl Into<gossipsub::TopicHash>,
        data: impl Into<Vec<u8>>,
    ) -> Result<gossipsub::MessageId, gossipsub::PublishError> {
        let id = self.inner.publish(topic, data)?;
        if self.on {
            self.remember(id.clone(), Instant::now());
        }
        Ok(id)
    }

    /// `gossipsub::Behaviour::report_message_validation_result`; for a
    /// locally delivered message it records the verdict (the router does not
    /// hold that copy) and settles a parked router copy with it.
    pub fn report_message_validation_result(
        &mut self,
        msg_id: &gossipsub::MessageId,
        propagation_source: &PeerId,
        acceptance: gossipsub::MessageAcceptance,
    ) -> bool {
        if self.on
            && let Some(real) = msg_id.0.strip_prefix(LOCAL_ID_PREFIX)
        {
            let real = gossipsub::MessageId::new(real);
            if let Some(verdict) = self.local.get_mut(&real) {
                *verdict = Some(acceptance);
            }
            if let Some((source, _)) = self.parked.remove(&real) {
                BudgetStats::bump(&self.stats.router_copy_settled, METRIC_ROUTER_COPY_SETTLED_TOTAL);
                return self.inner.report_message_validation_result(&real, &source, acceptance);
            }
            return false;
        }
        self.inner.report_message_validation_result(msg_id, propagation_source, acceptance)
    }

    /// Records `id`; false if it was already known.
    fn remember(&mut self, id: gossipsub::MessageId, now: Instant) -> bool {
        let ttl = self.config.duplicate_cache_time();
        while let Some((at, _)) = self.order.front() {
            if now.saturating_duration_since(*at) <= ttl && self.order.len() < SEEN_CAP {
                break;
            }
            if let Some((_, old)) = self.order.pop_front() {
                self.seen.remove(&old);
                self.local.remove(&old);
                // Its verdict can no longer come: settle the router copy.
                if let Some((source, _)) = self.parked.remove(&old) {
                    self.ignore_parked(&old, &source);
                }
            }
        }
        if !self.seen.insert(id.clone()) {
            return false;
        }
        self.order.push_back((now, id));
        true
    }

    fn ignore_parked(&mut self, id: &gossipsub::MessageId, source: &PeerId) {
        BudgetStats::bump(&self.stats.parked_expired, METRIC_PARKED_EXPIRED_TOTAL);
        let _ = self.inner.report_message_validation_result(id, source, gossipsub::MessageAcceptance::Ignore);
    }

    /// Reports `Ignore` for every parked router copy past its deadline.
    fn expire_parked(&mut self, now: Instant) {
        while let Some((deadline, _)) = self.parked_order.front() {
            if *deadline > now {
                break;
            }
            let Some((deadline, id)) = self.parked_order.pop_front() else { break };
            // A copy settled by its verdict left `parked` already; a stale
            // order entry is skipped.
            if self.parked.get(&id).is_some_and(|(_, at)| *at == deadline)
                && let Some((source, _)) = self.parked.remove(&id)
            {
                self.ignore_parked(&id, &source);
            }
        }
    }

    /// Arms the wake for the earliest parked deadline; true if it has passed.
    fn arm_park_timer(&mut self, cx: &mut Context<'_>) -> bool {
        let Some((deadline, _)) = self.parked_order.front() else {
            self.park_timer = None;
            return false;
        };
        let at = tokio::time::Instant::from_std(*deadline);
        match &mut self.park_timer {
            Some(timer) if timer.deadline() == at => {}
            slot => *slot = Some(Box::pin(tokio::time::sleep_until(at))),
        }
        self.park_timer.as_mut().is_some_and(|timer| timer.as_mut().poll(cx).is_ready())
    }
}

impl std::ops::Deref for PeerTagged {
    type Target = Inner;
    fn deref(&self) -> &Inner {
        &self.inner
    }
}

impl std::ops::DerefMut for PeerTagged {
    fn deref_mut(&mut self) -> &mut Inner {
        &mut self.inner
    }
}

impl NetworkBehaviour for PeerTagged {
    type ConnectionHandler = <Inner as NetworkBehaviour>::ConnectionHandler;
    type ToSwarm = gossipsub::Event;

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
        self.inner.handle_established_inbound_connection(id, peer, local, remote)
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
        addr: &Multiaddr,
        role: Endpoint,
        port_use: PortUse,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        self.inner.handle_established_outbound_connection(id, peer, addr, role, port_use)
    }

    fn on_swarm_event(&mut self, event: FromSwarm<'_>) {
        self.inner.on_swarm_event(event);
    }

    fn on_connection_handler_event(&mut self, peer: PeerId, id: ConnectionId, event: THandlerOutEvent<Self>) {
        if !self.on {
            self.inner.on_connection_handler_event(peer, id, event);
            return;
        }
        // One handler event is one RPC from one peer, handled synchronously:
        // every message of it is charged to `peer`.
        *lock(&self.current) = Some(peer);
        self.inner.on_connection_handler_event(peer, id, event);
        *lock(&self.current) = None;
    }

    fn poll(&mut self, cx: &mut Context<'_>) -> Poll<ToSwarm<Self::ToSwarm, THandlerInEvent<Self>>> {
        if !self.on {
            return self.inner.poll(cx);
        }
        let now = Instant::now();
        self.expire_parked(now);
        loop {
            let next = lock(&self.overflow).pop_front();
            let Some((peer, message)) = next else { break };
            let real = self.config.message_id(&message);
            if !self.remember(real.clone(), now) {
                // Published by this node, or already delivered by the router.
                self.stats.local_known.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            self.local.insert(real.clone(), None);
            BudgetStats::bump(&self.stats.local_delivered, METRIC_LOCAL_DELIVERED_TOTAL);
            let mut local_id = LOCAL_ID_PREFIX.to_vec();
            local_id.extend_from_slice(&real.0);
            return Poll::Ready(ToSwarm::GenerateEvent(gossipsub::Event::Message {
                propagation_source: peer,
                message_id: gossipsub::MessageId(local_id),
                message,
            }));
        }
        loop {
            let polled = self.inner.poll(cx);
            if let Poll::Ready(ToSwarm::GenerateEvent(gossipsub::Event::Message {
                propagation_source,
                message_id,
                ..
            })) = &polled
            {
                let (id, source) = (message_id.clone(), *propagation_source);
                self.remember(id.clone(), now);
                // Guard on: judged on its own (review B1).
                let pending = if self.guard { None } else { self.local.get(&id).copied() };
                match pending {
                    // Delivered on the local path and judged: settle the
                    // router's copy with that verdict, do not deliver again.
                    Some(Some(verdict)) => {
                        let _ = self.inner.report_message_validation_result(&id, &source, verdict);
                        BudgetStats::bump(&self.stats.router_copy_settled, METRIC_ROUTER_COPY_SETTLED_TOTAL);
                        continue;
                    }
                    // Without validation the router forwarded it already.
                    Some(None) if !self.config.validate_messages() => {
                        BudgetStats::bump(&self.stats.router_copy_settled, METRIC_ROUTER_COPY_SETTLED_TOTAL);
                        continue;
                    }
                    // Verdict pending: park the router's copy until it comes,
                    // or report Ignore at the deadline.
                    Some(None) => {
                        let deadline = now + self.park_ttl;
                        self.parked.insert(id.clone(), (source, deadline));
                        self.parked_order.push_back((deadline, id));
                        self.stats.parked.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    None => {}
                }
            }
            if polled.is_pending() && self.arm_park_timer(cx) {
                cx.waker().wake_by_ref();
            }
            return polled;
        }
    }
}

#[cfg(test)]
#[path = "gossip_budget_tests.rs"]
mod tests;
