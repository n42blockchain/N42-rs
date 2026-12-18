// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Unit tests of the gossip flood guard: each layer alone, then the local
//! delivery rules on real swarms over loopback TCP.

use super::*;
use futures::io::Cursor;
use futures::{AsyncReadExt, AsyncWriteExt, StreamExt};
use libp2p::gossipsub::{DataTransform, IdentTopic, MessageAcceptance};
use libp2p::swarm::SwarmEvent;
use libp2p::{Swarm, SwarmBuilder};

fn rate(per_sec: f64, burst: f64) -> Rate {
    Rate { per_sec, burst }
}

// ----------------------------------------------------------------- rates

#[test]
fn a_rate_parses_and_a_malformed_one_is_an_error() {
    assert_eq!("262144:1048576".parse::<Rate>(), Ok(rate(262_144.0, 1_048_576.0)));
    assert_eq!(" 512 : 256 ".parse::<Rate>(), Ok(rate(512.0, 256.0)));
    for bad in ["0:10", "10", "x:y", "10:0", "-1:5", "inf:5", "5:NaN", ""] {
        assert!(bad.parse::<Rate>().is_err(), "{bad} must be refused");
    }
}

#[test]
fn an_own_lane_without_the_message_budget_is_refused() {
    let mut config = GossipBudgetConfig::default();
    assert!(config.is_off());
    assert!(config.validate().is_ok());
    config.own = Some(rate(50.0, 50.0));
    assert!(config.validate().is_err(), "the own lane would be inert");
    config.messages = Some(rate(512.0, 256.0));
    assert!(config.validate().is_ok());
    assert!(!config.is_off());
}

#[test]
fn a_bucket_grants_its_burst_then_waits_for_refill() {
    let buckets = Buckets::new(rate(1000.0, 100.0));
    let peer = PeerId::random();
    let t0 = Instant::now();
    assert_eq!(buckets.grant(&peer, 500, t0), Ok(100));
    buckets.debit(&peer, 100);
    let wait = buckets.grant(&peer, 10, t0).unwrap_err();
    assert!(wait <= Duration::from_millis(11), "{wait:?}");
    // 50 ms later: 50 bytes refilled, enough for a 50-byte read but not for
    // a 500-byte one (the minimum grant is the whole 100-byte burst).
    let t1 = t0 + Duration::from_millis(50);
    assert!(buckets.grant(&peer, 500, t1).is_err());
    assert_eq!(buckets.grant(&peer, 50, t1), Ok(50));
    // A zero-length read is granted zero, never one byte (review N5).
    assert_eq!(buckets.grant(&peer, 0, t0), Ok(0));
}

#[test]
fn the_minimum_grant_avoids_one_byte_reads() {
    let buckets = Buckets::new(rate(100.0, 4096.0));
    let peer = PeerId::random();
    let t0 = Instant::now();
    assert_eq!(buckets.grant(&peer, 4096, t0), Ok(4096));
    buckets.debit(&peer, 4096);
    // 10 bytes refilled: below the minimum grant, so it waits.
    assert!(buckets.grant(&peer, 4096, t0 + Duration::from_millis(100)).is_err());
    // About 1,100 refilled 11 s later (the debit read the clock a moment
    // after t0): above the minimum grant, so a large read gets what is there.
    let granted = buckets.grant(&peer, 4096, t0 + Duration::from_secs(11)).unwrap();
    assert!((1090..=1100).contains(&granted), "{granted}");
}

#[test]
fn the_bucket_is_per_peer_not_per_substream() {
    let buckets = Buckets::new(rate(1000.0, 100.0));
    let peer = PeerId::random();
    let t0 = Instant::now();
    buckets.grant(&peer, 100, t0).unwrap();
    buckets.debit(&peer, 100);
    assert!(buckets.clone().grant(&peer, 1, t0).is_err(), "a second substream finds the same empty bucket");
    assert_eq!(buckets.grant(&PeerId::random(), 100, t0), Ok(100));
}

// ---------------------------------------------------------- layer 1 sniff

/// A substream as the listener sees it: the dialer's bytes to read, and
/// what this side writes.
struct TestIo {
    read: Cursor<Vec<u8>>,
    written: Vec<u8>,
}

impl AsyncRead for TestIo {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.read).poll_read(cx, buf)
    }
}

impl AsyncWrite for TestIo {
    fn poll_write(mut self: Pin<&mut Self>, _: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        self.written.extend_from_slice(buf);
        Poll::Ready(Ok(buf.len()))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// One multistream-select line: uvarint length, text, newline.
fn line(text: &str) -> Vec<u8> {
    let mut bytes = vec![u8::try_from(text.len() + 1).unwrap()];
    bytes.extend_from_slice(text.as_bytes());
    bytes.push(b'\n');
    bytes
}

/// An inbound substream after multistream-select in which this side (the
/// listener) wrote `replies`; `payload` dialer bytes remain to read.
async fn listener(replies: &[&str], payload: Vec<u8>, owner: Option<(PeerId, Buckets)>) -> Throttled<TestIo> {
    let mut stream = Throttled::new(TestIo { read: Cursor::new(payload), written: Vec::new() }, owner);
    for reply in replies {
        stream.write_all(&line(reply)).await.unwrap();
    }
    stream
}

const ACCEPT_MESHSUB: &[&str] = &["/multistream/1.0.0", "/meshsub/1.1.0"];

#[tokio::test]
async fn an_inbound_meshsub_substream_is_read_at_the_budget_rate() {
    let buckets = Buckets::new(rate(10_000.0, 1_000.0));
    let peer = PeerId::random();
    let mut stream = listener(ACCEPT_MESHSUB, vec![7; 6_000], Some((peer, buckets.clone()))).await;
    assert!(matches!(stream.mode, Mode::Gossip));
    let start = std::time::Instant::now();
    let mut out = Vec::new();
    stream.read_to_end(&mut out).await.unwrap();
    assert_eq!(out.len(), 6_000, "nothing dropped");
    let took = start.elapsed();
    // About (6,000 - 1,000 burst) / 10,000 per second.
    assert!(took >= Duration::from_millis(400) && took <= Duration::from_millis(1_500), "{took:?}");
    assert!(buckets.longest_wait(&peer) > Duration::ZERO);
}

/// Review B3: refused proposals before `/meshsub/` (any number) do not
/// escape the throttle, and dialer bytes that merely contain `/meshsub/` do
/// not make another protocol's stream throttled.
#[tokio::test]
async fn the_class_follows_the_listener_reply_not_the_dialer_bytes() {
    let buckets = Buckets::new(rate(10.0, 10.0));
    let peer = PeerId::random();
    let mut replies = vec!["/multistream/1.0.0"];
    replies.extend(std::iter::repeat_n("na", 300));
    replies.push("/meshsub/1.1.0");
    let stream = listener(&replies, Vec::new(), Some((peer, buckets.clone()))).await;
    assert!(matches!(stream.mode, Mode::Gossip));
    let mut data = b"/meshsub/1.1.0\n".repeat(10);
    data.extend(vec![7; 50_000]);
    let mut other =
        listener(&["/multistream/1.0.0", "/n42/status/1"], data.clone(), Some((peer, buckets.clone()))).await;
    assert!(matches!(other.mode, Mode::Plain));
    let start = std::time::Instant::now();
    let mut out = Vec::new();
    other.read_to_end(&mut out).await.unwrap();
    assert_eq!(out.len(), data.len());
    assert!(start.elapsed() < Duration::from_millis(100));
}

/// Re-review B3: an `ls` reply (a nested protocol list naming `/meshsub/`)
/// before the accepted `/meshsub/` neither settles the class as Plain nor
/// as Gossip; the echo that follows makes it Gossip.
#[tokio::test]
async fn an_ls_reply_then_the_meshsub_echo_gives_gossip() {
    let buckets = Buckets::new(rate(10.0, 10.0));
    let peer = PeerId::random();
    let mut stream = listener(&["/multistream/1.0.0"], Vec::new(), Some((peer, buckets))).await;
    // As multistream-select frames `Message::Protocols`: a length-prefixed
    // body of length-prefixed lines, then a newline.
    let mut inner = line("/meshsub/1.1.0");
    inner.extend(line("/ipfs/id/1.0.0"));
    let mut list = vec![u8::try_from(inner.len() + 1).unwrap()];
    list.extend(inner);
    list.push(b'\n');
    stream.write_all(&list).await.unwrap();
    assert!(matches!(stream.mode, Mode::Sniffing { .. }), "an ls reply decides nothing");
    // Coalesced with the echo in one write, byte by byte: still Gossip.
    let echo = line("/meshsub/1.1.0");
    for byte in &echo {
        stream.write_all(std::slice::from_ref(byte)).await.unwrap();
    }
    assert!(matches!(stream.mode, Mode::Gossip));
}

#[tokio::test]
async fn bytes_read_before_the_class_is_known_are_charged() {
    let buckets = Buckets::new(rate(1.0, 1_000.0));
    let peer = PeerId::random();
    let mut stream = Throttled::new(
        TestIo { read: Cursor::new(vec![7; 600]), written: Vec::new() },
        Some((peer, buckets.clone())),
    );
    let mut buf = vec![0; 600];
    // V1Lazy: the dialer's data arrives before this side's echo.
    assert_eq!(stream.read(&mut buf).await.unwrap(), 600);
    for reply in ACCEPT_MESHSUB {
        stream.write_all(&line(reply)).await.unwrap();
    }
    assert!(matches!(stream.mode, Mode::Gossip));
    // 1,000 - 600 left: a 1,000-byte read waits, a 400-byte one does not.
    let now = Instant::now();
    assert!(buckets.grant(&peer, 1_000, now).is_err());
    assert_eq!(buckets.grant(&peer, 400, now), Ok(400));
}

#[tokio::test]
async fn outbound_substreams_are_not_throttled() {
    let mut outbound = Throttled::new(TestIo { read: Cursor::new(vec![7; 50_000]), written: Vec::new() }, None);
    assert!(matches!(outbound.mode, Mode::Plain));
    let start = std::time::Instant::now();
    let mut out = Vec::new();
    outbound.read_to_end(&mut out).await.unwrap();
    assert_eq!(out.len(), 50_000);
    assert!(start.elapsed() < Duration::from_millis(100));
}

// -------------------------------------------------------- layer 2 transform

fn raw(topic: &gossipsub::TopicHash, data: Vec<u8>) -> gossipsub::RawMessage {
    gossipsub::RawMessage {
        source: None,
        data,
        sequence_number: None,
        topic: topic.clone(),
        signature: None,
        key: None,
        validated: false,
    }
}

fn from_peer(transform: &BudgetTransform, peer: PeerId) {
    *lock(&transform.current) = Some(peer);
}

#[test]
fn the_off_transform_is_the_identity() {
    let transform = BudgetTransform::off();
    assert!(!transform.is_on());
    from_peer(&transform, PeerId::random());
    let topic = gossipsub::TopicHash::from_raw("consensus");
    for _ in 0..1000 {
        let message = transform.inbound_transform(raw(&topic, vec![1, 2, 3])).unwrap();
        assert_eq!(message.data, vec![1, 2, 3]);
    }
    assert!(lock(&transform.overflow).is_empty());
}

/// Review B2: only the configured (consensus) topics are charged.
#[test]
fn only_the_budget_topics_are_charged() {
    let peer = PeerId::random();
    let consensus = gossipsub::TopicHash::from_raw("consensus");
    let blocks = gossipsub::TopicHash::from_raw("blocks");
    let transform = BudgetTransform::new(Some(rate(0.001, 2.0)), [consensus.clone()], None);
    from_peer(&transform, peer);
    for _ in 0..50 {
        assert!(transform.inbound_transform(raw(&blocks, vec![1])).is_ok());
    }
    assert!(transform.inbound_transform(raw(&consensus, vec![1])).is_ok());
    assert!(transform.inbound_transform(raw(&consensus, vec![2])).is_ok());
    assert!(transform.inbound_transform(raw(&consensus, vec![3])).is_err());
    assert!(transform.inbound_transform(raw(&blocks, vec![1])).is_ok());
    // The over-budget message waits for local delivery: not lost.
    assert_eq!(lock(&transform.overflow).len(), 1);
    assert_eq!(transform.stats.over_budget.load(Ordering::Relaxed), 1);
    // Another peer has a bucket of its own.
    from_peer(&transform, PeerId::random());
    assert!(transform.inbound_transform(raw(&consensus, vec![4])).is_ok());
}

/// data = [kind, view, signer]
fn test_lane(index_of: HashMap<PeerId, u32>, own: Rate) -> OwnLane {
    OwnLane {
        signer_of: Arc::new(|_, d: &[u8]| Some(OwnKey { kind: d[0], view: u64::from(d[1]), signer: u32::from(d[2]) })),
        index_of,
        rate: own,
    }
}

/// Ruling 2026-12-17 + review: once the relay bucket is empty, a peer's own
/// messages (signer == its mapped index) take its own lane, one copy per
/// (kind, view); a relayed message (another signer) and a repeat do not.
#[test]
fn the_own_lane_takes_only_the_mapped_signers_messages_once_per_kind_and_view() {
    let peer = PeerId::random();
    let topic = gossipsub::TopicHash::from_raw("consensus");
    let transform = BudgetTransform::new(
        Some(rate(0.001, 1.0)),
        [topic.clone()],
        Some(test_lane(HashMap::from([(peer, 4)]), rate(0.001, 10.0))),
    );
    from_peer(&transform, peer);
    assert!(transform.inbound_transform(raw(&topic, vec![2, 1, 9])).is_ok(), "the relay bucket's one token");
    assert!(transform.inbound_transform(raw(&topic, vec![2, 1, 9])).is_err(), "relayed: over budget");
    assert!(transform.inbound_transform(raw(&topic, vec![2, 1, 4])).is_ok(), "own: own lane");
    assert!(transform.inbound_transform(raw(&topic, vec![2, 1, 4])).is_err(), "a repeat (kind, view)");
    assert!(transform.inbound_transform(raw(&topic, vec![3, 1, 4])).is_ok(), "another kind");
    assert!(transform.inbound_transform(raw(&topic, vec![2, 2, 4])).is_ok(), "another view");
    assert_eq!(lock(&transform.overflow).len(), 2, "over budget = local delivery, none dropped");
    assert_eq!(transform.stats.own_lane.load(Ordering::Relaxed), 3);
}

/// The map moves budget only: a peer claiming another member's index, an
/// unmapped peer, and a node with no map at all all stay on the relay lane.
#[test]
fn without_a_matching_map_entry_everything_uses_the_relay_lane() {
    let (mapped, unmapped) = (PeerId::random(), PeerId::random());
    let topic = gossipsub::TopicHash::from_raw("consensus");
    let lane = || Some(test_lane(HashMap::from([(mapped, 4)]), rate(0.001, 10.0)));
    let transform = BudgetTransform::new(Some(rate(0.001, 1.0)), [topic.clone()], lane());
    // The mapped peer relaying member 5's message: relay lane.
    from_peer(&transform, mapped);
    assert!(transform.inbound_transform(raw(&topic, vec![2, 1, 5])).is_ok());
    assert!(transform.inbound_transform(raw(&topic, vec![2, 2, 5])).is_err());
    // An unmapped peer sending messages signed 4: relay lane only.
    from_peer(&transform, unmapped);
    assert!(transform.inbound_transform(raw(&topic, vec![2, 1, 4])).is_ok());
    assert!(transform.inbound_transform(raw(&topic, vec![2, 2, 4])).is_err());
    // No map: the lane is never taken.
    let no_map = BudgetTransform::new(
        Some(rate(0.001, 1.0)),
        [topic.clone()],
        Some(test_lane(HashMap::new(), rate(0.001, 10.0))),
    );
    from_peer(&no_map, mapped);
    assert!(no_map.inbound_transform(raw(&topic, vec![2, 1, 4])).is_ok());
    assert!(no_map.inbound_transform(raw(&topic, vec![2, 2, 4])).is_err());
    assert_eq!(no_map.stats.own_lane.load(Ordering::Relaxed), 0);
    // An own lane without a relay rate is inert (validate() refuses it).
    let inert = BudgetTransform::new(None, [topic.clone()], lane());
    assert!(!inert.is_on() && inert.own.is_none());
}

#[test]
fn a_message_outside_an_rpc_is_not_charged() {
    let topic = gossipsub::TopicHash::from_raw("consensus");
    let transform = BudgetTransform::new(Some(rate(0.001, 1.0)), [topic.clone()], None);
    for _ in 0..10 {
        assert!(transform.inbound_transform(raw(&topic, vec![1])).is_ok());
    }
}

// ------------------------------------------- local delivery on real swarms

const GENESIS: alloy_primitives::B256 = alloy_primitives::B256::repeat_byte(0x5a);

fn topic() -> IdentTopic {
    IdentTopic::new("budget-test")
}

fn router_config() -> gossipsub::Config {
    crate::config::gov5_gossipsub_config(GENESIS).unwrap()
}

/// X: the node under test, with a one-message relay budget per peer.
fn guarded(park_ttl: Option<Duration>) -> Swarm<PeerTagged> {
    let transform = BudgetTransform::new(Some(rate(0.001, 1.0)), [topic().hash()], None);
    let mut behaviour =
        PeerTagged::new(gossipsub::MessageAuthenticity::Anonymous, router_config(), transform).unwrap();
    if let Some(ttl) = park_ttl {
        behaviour.set_park_ttl(ttl);
    }
    let mut swarm = SwarmBuilder::with_new_identity()
        .with_tokio()
        .with_tcp(Default::default(), libp2p::noise::Config::new, crate::config::yamux_config)
        .unwrap()
        .with_behaviour(|_| behaviour)
        .unwrap()
        .with_swarm_config(|c| c.with_idle_connection_timeout(Duration::from_secs(60)))
        .build();
    swarm.behaviour_mut().subscribe(&topic()).unwrap();
    swarm
}

fn plain() -> Swarm<gossipsub::Behaviour> {
    let mut swarm = SwarmBuilder::with_new_identity()
        .with_tokio()
        .with_tcp(Default::default(), libp2p::noise::Config::new, crate::config::yamux_config)
        .unwrap()
        .with_behaviour(|_| {
            gossipsub::Behaviour::<gossipsub::IdentityTransform>::new(gossipsub::MessageAuthenticity::Anonymous, router_config()).unwrap()
        })
        .unwrap()
        .with_swarm_config(|c| c.with_idle_connection_timeout(Duration::from_secs(60)))
        .build();
    swarm.behaviour_mut().subscribe(&topic()).unwrap();
    swarm
}

/// A message X's node saw: its id and bytes.
type Delivered = (gossipsub::MessageId, PeerId, Vec<u8>);

/// X, and Y and Z dialled into it; returns once X sees both subscribed and
/// both see X.
async fn trio(park_ttl: Option<Duration>) -> (Swarm<PeerTagged>, Swarm<gossipsub::Behaviour>, Swarm<gossipsub::Behaviour>) {
    let mut x = guarded(park_ttl);
    x.listen_on("/ip4/127.0.0.1/tcp/0".parse().unwrap()).unwrap();
    let addr = loop {
        if let SwarmEvent::NewListenAddr { address, .. } = x.select_next_some().await {
            break address;
        }
    };
    let (mut y, mut z) = (plain(), plain());
    y.dial(addr.clone()).unwrap();
    z.dial(addr).unwrap();
    let x_id = *x.local_peer_id();
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            tokio::select! {
                _ = x.select_next_some() => {}
                _ = y.select_next_some() => {}
                _ = z.select_next_some() => {}
            }
            let x_sees = x.behaviour().all_peers().filter(|(_, topics)| !topics.is_empty()).count() == 2;
            let peers_see =
                [&y, &z].iter().all(|s| s.behaviour().all_peers().any(|(p, t)| *p == x_id && !t.is_empty()));
            if x_sees && peers_see {
                return;
            }
        }
    })
    .await
    .expect("the trio subscribes within 20 s");
    (x, y, z)
}

/// Drives all three for `span`, handing X's deliveries to `on_x`.
async fn drive(
    span: Duration,
    x: &mut Swarm<PeerTagged>,
    y: &mut Swarm<gossipsub::Behaviour>,
    z: &mut Swarm<gossipsub::Behaviour>,
    mut on_x: impl FnMut(&mut Swarm<PeerTagged>, Delivered),
) {
    let until = tokio::time::Instant::now() + span;
    loop {
        tokio::select! {
            () = tokio::time::sleep_until(until) => return,
            event = x.select_next_some() => {
                if let SwarmEvent::Behaviour(gossipsub::Event::Message { propagation_source, message_id, message }) = event {
                    on_x(x, (message_id, propagation_source, message.data));
                }
            }
            _ = y.select_next_some() => {}
            _ = z.select_next_some() => {}
        }
    }
}

fn is_local(id: &gossipsub::MessageId) -> bool {
    id.0.starts_with(LOCAL_ID_PREFIX)
}

/// Review B1: Y is over budget and sends M first, so X's node gets M on the
/// local path and judges it; Z's later honest copy of M is settled by the
/// wrapper with that verdict and never reaches the node a second time.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_over_budget_copy_first_then_the_honest_copy_is_delivered_once() {
    let (mut x, mut y, mut z) = trio(None).await;
    let stats = x.behaviour().stats();
    y.behaviour_mut().publish(topic(), b"y-garbage".to_vec()).unwrap();
    y.behaviour_mut().publish(topic(), b"the-message".to_vec()).unwrap();
    let mut seen: Vec<Delivered> = Vec::new();
    let mut report = |x: &mut Swarm<PeerTagged>, d: Delivered| {
        x.behaviour_mut().report_message_validation_result(&d.0, &d.1, MessageAcceptance::Accept);
        seen.push(d);
    };
    drive(Duration::from_millis(1500), &mut x, &mut y, &mut z, &mut report).await;
    z.behaviour_mut().publish(topic(), b"the-message".to_vec()).unwrap();
    drive(Duration::from_millis(1500), &mut x, &mut y, &mut z, &mut report).await;
    let copies: Vec<_> = seen.iter().filter(|d| d.2 == b"the-message").collect();
    assert_eq!(copies.len(), 1, "the node sees the message once: {copies:?}");
    assert!(is_local(&copies[0].0), "the first copy came over budget");
    assert_eq!(stats.local_delivered.load(Ordering::Relaxed), 1);
    assert_eq!(stats.router_copy_settled.load(Ordering::Relaxed), 1, "Z's copy settled by the wrapper");
    assert_eq!(stats.parked.load(Ordering::Relaxed), 0);
}

/// A router copy that arrives before the local copy's verdict is parked,
/// then settled when the verdict is reported (asynchronous verification).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_router_copy_before_the_verdict_is_parked_then_settled() {
    let (mut x, mut y, mut z) = trio(None).await;
    let stats = x.behaviour().stats();
    y.behaviour_mut().publish(topic(), b"y-garbage".to_vec()).unwrap();
    y.behaviour_mut().publish(topic(), b"the-message".to_vec()).unwrap();
    let mut held: Vec<Delivered> = Vec::new();
    let mut hold = |_: &mut Swarm<PeerTagged>, d: Delivered| held.push(d);
    drive(Duration::from_millis(1500), &mut x, &mut y, &mut z, &mut hold).await;
    z.behaviour_mut().publish(topic(), b"the-message".to_vec()).unwrap();
    drive(Duration::from_millis(1500), &mut x, &mut y, &mut z, &mut hold).await;
    let copies: Vec<_> = held.iter().filter(|d| d.2 == b"the-message").cloned().collect();
    assert_eq!(copies.len(), 1, "still one copy for the node");
    assert_eq!(stats.parked.load(Ordering::Relaxed), 1, "Z's copy parked");
    assert_eq!(stats.router_copy_settled.load(Ordering::Relaxed), 0);
    let (id, source, _) = &copies[0];
    x.behaviour_mut().report_message_validation_result(id, source, MessageAcceptance::Accept);
    assert_eq!(stats.router_copy_settled.load(Ordering::Relaxed), 1, "the verdict settled the parked copy");
    assert_eq!(stats.parked_expired.load(Ordering::Relaxed), 0);
}

/// Item 3: a parked router copy whose verdict never comes is reported
/// `Ignore` at its deadline, so gossipsub holds no unreported message.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_parked_copy_without_a_verdict_is_reported_ignore_at_expiry() {
    let (mut x, mut y, mut z) = trio(Some(Duration::from_millis(300))).await;
    let stats = x.behaviour().stats();
    y.behaviour_mut().publish(topic(), b"y-garbage".to_vec()).unwrap();
    y.behaviour_mut().publish(topic(), b"the-message".to_vec()).unwrap();
    let mut never = |_: &mut Swarm<PeerTagged>, _: Delivered| {};
    drive(Duration::from_millis(1500), &mut x, &mut y, &mut z, &mut never).await;
    z.behaviour_mut().publish(topic(), b"the-message".to_vec()).unwrap();
    drive(Duration::from_millis(1500), &mut x, &mut y, &mut z, &mut never).await;
    assert_eq!(stats.parked.load(Ordering::Relaxed), 1);
    assert_eq!(stats.parked_expired.load(Ordering::Relaxed), 1, "reported Ignore when the deadline passed");
    assert!(x.behaviour().parked.is_empty());
}

/// The budget off: PeerTagged only delegates; nothing is remembered.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn with_the_budget_off_the_wrapper_only_delegates() {
    let mut behaviour =
        PeerTagged::new(gossipsub::MessageAuthenticity::Anonymous, router_config(), BudgetTransform::off()).unwrap();
    assert!(!behaviour.is_on());
    behaviour.subscribe(&topic()).unwrap();
    // Publishing with no peers fails as plain gossipsub does, and leaves no trace.
    assert!(behaviour.publish(topic(), b"x".to_vec()).is_err());
    assert!(behaviour.seen.is_empty() && behaviour.order.is_empty());
}

// ------------------------------------------------- layer 1 on real swarms

/// The real multistream-select exchange classifies the gossipsub stream:
/// Y's 120 KiB of gossip into a 24 KiB/s layer-1 bucket (burst 16 KiB)
/// arrives complete and takes about (120 - 16) / 24 s.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn layer_1_throttles_a_real_gossipsub_stream_and_drops_nothing() {
    let buckets = Buckets::new(rate(24.0 * 1024.0, 16.0 * 1024.0));
    let mut x = SwarmBuilder::with_new_identity()
        .with_tokio()
        .with_other_transport(|key| throttled_tcp(key, buckets.clone(), crate::config::yamux_config()))
        .unwrap()
        .with_behaviour(|_| {
            gossipsub::Behaviour::<gossipsub::IdentityTransform>::new(gossipsub::MessageAuthenticity::Anonymous, router_config()).unwrap()
        })
        .unwrap()
        .with_swarm_config(|c| c.with_idle_connection_timeout(Duration::from_secs(60)))
        .build();
    x.behaviour_mut().subscribe(&topic()).unwrap();
    x.listen_on("/ip4/127.0.0.1/tcp/0".parse().unwrap()).unwrap();
    let addr = loop {
        if let SwarmEvent::NewListenAddr { address, .. } = x.select_next_some().await {
            break address;
        }
    };
    let mut y = plain();
    let y_id = *y.local_peer_id();
    let x_id = *x.local_peer_id();
    y.dial(addr).unwrap();
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            tokio::select! {
                _ = x.select_next_some() => {}
                _ = y.select_next_some() => {}
            }
            if y.behaviour().all_peers().any(|(p, t)| *p == x_id && !t.is_empty()) {
                return;
            }
        }
    })
    .await
    .expect("Y sees X subscribed");
    const COUNT: usize = 120;
    for i in 0..COUNT {
        let mut data = vec![u8::try_from(i).unwrap(); 1024];
        data[1] = 0xee;
        y.behaviour_mut().publish(topic(), data).unwrap();
    }
    let start = std::time::Instant::now();
    let mut got = HashSet::new();
    tokio::time::timeout(Duration::from_secs(30), async {
        while got.len() < COUNT {
            tokio::select! {
                event = x.select_next_some() => {
                    if let SwarmEvent::Behaviour(gossipsub::Event::Message { propagation_source, message_id, message }) = event {
                        got.insert(message.data[0]);
                        x.behaviour_mut().report_message_validation_result(&message_id, &propagation_source, MessageAcceptance::Accept);
                    }
                }
                _ = y.select_next_some() => {}
            }
        }
    })
    .await
    .expect("every message arrives");
    let took = start.elapsed();
    assert!(took >= Duration::from_millis(2500), "the stream was read at the budget rate: {took:?}");
    assert!(buckets.longest_wait(&y_id) > Duration::ZERO, "Y's bucket waited");
}

// ------------------------------------------------ P1 carry-over, layer-1 pause

/// P1 (coordinator gap): past the local queue's mark an over-budget copy
/// is carried over to later polls and counted, never dropped.
#[test]
fn over_budget_copies_past_the_mark_are_carried_over_not_dropped() {
    let topic = gossipsub::TopicHash::from_raw("consensus");
    let transform = BudgetTransform::new(Some(rate(0.001, 1.0)), [topic.clone()], None);
    from_peer(&transform, PeerId::random());
    let total = LOCAL_DELIVERY_MARK + 904;
    let mut errs = 0;
    for i in 0..=total {
        if transform.inbound_transform(raw(&topic, (i as u32).to_be_bytes().to_vec())).is_err() {
            errs += 1;
        }
    }
    assert_eq!(errs, total, "the first took the one token, every other is over budget");
    assert_eq!(lock(&transform.overflow).len(), total, "all of them held for local delivery");
    assert_eq!(transform.stats.local_full.load(Ordering::Relaxed), 904, "counted as carried over");
}

/// A paused peer's inbound gossip stream is not read until it resumes;
/// another peer's is untouched.
#[tokio::test]
async fn a_paused_stream_waits_for_resume_and_loses_nothing() {
    let buckets = Buckets::new(rate(1e9, 1e9));
    let peer = PeerId::random();
    let payload = vec![7u8; 4096];
    let mut stream = listener(ACCEPT_MESHSUB, payload.clone(), Some((peer, buckets.clone()))).await;
    buckets.pause(peer);
    let mut buf = vec![0u8; 8192];
    let read = tokio::time::timeout(Duration::from_millis(100), stream.read(&mut buf)).await;
    assert!(read.is_err(), "paused: nothing read");
    let resumer = buckets.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(50)).await;
        resumer.resume(&peer);
    });
    let mut got = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut got)).await.unwrap().unwrap();
    assert_eq!(got, payload);
    // Pausing one peer does not touch another's stream.
    let other = PeerId::random();
    let mut stream = listener(ACCEPT_MESHSUB, payload.clone(), Some((other, buckets.clone()))).await;
    buckets.pause(peer);
    let mut got = Vec::new();
    tokio::time::timeout(Duration::from_secs(1), stream.read_to_end(&mut got)).await.unwrap().unwrap();
    assert_eq!(got, payload);
}

/// Coordinator gap: layer 1 does not delay control frames. X reads Y's
/// gossip stream through a bucket, and Y's stream is paused outright; yet X
/// sends Y a 600 KiB message, more than yamux's initial 256 KiB stream
/// window, so it gets through only if X's muxer keeps reading Y's window
/// updates (connection-level yamux frames, never throttled). Y's own
/// gossip then arrives complete once X resumes it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn layer_1_does_not_delay_the_connections_control_frames() {
    let buckets = Buckets::new(rate(4.0 * 1024.0, 4.0 * 1024.0));
    let mut x = SwarmBuilder::with_new_identity()
        .with_tokio()
        .with_other_transport(|key| throttled_tcp(key, buckets.clone(), crate::config::yamux_config()))
        .unwrap()
        .with_behaviour(|_| {
            gossipsub::Behaviour::<gossipsub::IdentityTransform>::new(gossipsub::MessageAuthenticity::Anonymous, router_config()).unwrap()
        })
        .unwrap()
        .with_swarm_config(|c| c.with_idle_connection_timeout(Duration::from_secs(60)))
        .build();
    x.behaviour_mut().subscribe(&topic()).unwrap();
    x.listen_on("/ip4/127.0.0.1/tcp/0".parse().unwrap()).unwrap();
    let addr = loop {
        if let SwarmEvent::NewListenAddr { address, .. } = x.select_next_some().await {
            break address;
        }
    };
    let mut y = plain();
    let (x_id, y_id) = (*x.local_peer_id(), *y.local_peer_id());
    y.dial(addr).unwrap();
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            tokio::select! {
                _ = x.select_next_some() => {}
                _ = y.select_next_some() => {}
            }
            let both = y.behaviour().all_peers().any(|(p, t)| *p == x_id && !t.is_empty())
                && x.behaviour().all_peers().any(|(p, t)| *p == y_id && !t.is_empty());
            if both {
                return;
            }
        }
    })
    .await
    .expect("X and Y see each other subscribed");
    buckets.pause(y_id);
    for i in 0..40u8 {
        let mut data = vec![i; 1024];
        data[1] = 0xee;
        y.behaviour_mut().publish(topic(), data).unwrap();
    }
    let big = vec![0x42u8; 600 * 1024];
    x.behaviour_mut().publish(topic(), big.clone()).unwrap();
    let start = std::time::Instant::now();
    let mut got_big = false;
    let mut from_y = HashSet::new();
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            tokio::select! {
                event = x.select_next_some() => {
                    if let SwarmEvent::Behaviour(gossipsub::Event::Message { propagation_source, message_id, message }) = event {
                        assert!(!buckets.is_paused(&y_id), "nothing of Y's is read while paused");
                        from_y.insert(message.data[0]);
                        x.behaviour_mut().report_message_validation_result(&message_id, &propagation_source, MessageAcceptance::Accept);
                    }
                }
                event = y.select_next_some() => {
                    if let SwarmEvent::Behaviour(gossipsub::Event::Message { propagation_source, message_id, message }) = event {
                        if message.data == big {
                            got_big = true;
                            assert!(start.elapsed() < Duration::from_secs(5), "the window updates were read: {:?}", start.elapsed());
                            assert!(from_y.is_empty());
                            buckets.resume(&y_id);
                        }
                        y.behaviour_mut().report_message_validation_result(&message_id, &propagation_source, MessageAcceptance::Accept);
                    }
                }
            }
            if got_big && from_y.len() == 40 {
                return;
            }
        }
    })
    .await
    .expect("X's 600 KiB reaches Y while Y's stream is paused, then Y's 40 reach X");
}
