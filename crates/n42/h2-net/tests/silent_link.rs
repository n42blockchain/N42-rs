// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! A peer whose connection fell silent dials again: gossip and direct requests
//! pass both ways on the new connection, while the silent one is still open
//! and after it has closed.

use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    sync::{
        atomic::{AtomicU8, Ordering},
        Arc,
    },
    time::Duration,
};

use alloy_primitives::B256;
use libp2p::{identity::Keypair, Multiaddr, PeerId};
use n42_h2_net::{H2V4Transport, TransportConfig, TransportEvent};
use n42_h2_primitives::consensus::H2V4ChainIdentity;

const IDENTITY: H2V4ChainIdentity = H2V4ChainIdentity { chain_id: 1, genesis_hash: B256::repeat_byte(7) };
const OPEN: u8 = 0;
const SILENT: u8 = 1;
const CLOSED: u8 = 2;

/// One way of the relay. Silent, it reads and sends nothing and keeps both
/// sockets open, as a cut line does.
fn carry(mut from: TcpStream, mut to: TcpStream, state: Arc<AtomicU8>) {
    from.set_read_timeout(Some(Duration::from_millis(50))).unwrap();
    let mut buffer = [0; 65536];
    while state.load(Ordering::SeqCst) != CLOSED {
        if state.load(Ordering::SeqCst) == SILENT {
            std::thread::sleep(Duration::from_millis(50));
            continue;
        }
        match from.read(&mut buffer) {
            Ok(read) if read > 0 => to.write_all(&buffer[..read]).unwrap(),
            Ok(_) => break,
            Err(_) => {}
        }
    }
    let _ = to.shutdown(std::net::Shutdown::Both);
}

/// Relays one connection to `port` and returns its own port.
fn relay(port: u16, state: Arc<AtomicU8>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let own = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let (near, _) = listener.accept().unwrap();
        let far = TcpStream::connect(("127.0.0.1", port)).unwrap();
        let back = (far.try_clone().unwrap(), near.try_clone().unwrap(), state.clone());
        std::thread::spawn(move || carry(back.0, back.1, back.2));
        carry(near, far, state);
    });
    own
}

fn member(key: &Keypair, port: u16, node: PeerId) -> H2V4Transport {
    let address: Multiaddr = format!("/ip4/127.0.0.1/tcp/{port}/p2p/{node}").parse().unwrap();
    let config = TransportConfig::new(IDENTITY).with_peer(address).with_redial_interval(Duration::from_millis(500));
    H2V4Transport::with_keypair(config, key.clone()).unwrap()
}

/// What `to` got of `from`'s in six seconds: gossip at all, and the direct
/// requests of ten.
async fn passes(from: &mut H2V4Transport, to: &mut H2V4Transport, mark: u8) -> (bool, usize) {
    let (target, mut tick) = (*to.local_peer_id(), tokio::time::interval(Duration::from_millis(250)));
    let (mut sent, mut gossip, mut direct) = (0u8, false, 0);
    let _ = tokio::time::timeout(Duration::from_secs(6), async {
        loop {
            tokio::select! {
                _ = tick.tick() => {
                    let _ = from.publish_transactions(vec![mark, sent]);
                    if sent < 10 { from.request_block(target, B256::with_last_byte(sent)) }
                    sent += 1;
                }
                _ = from.next_event() => {}
                event = to.next_event() => match event {
                    Some(TransportEvent::Transactions { data, .. }) if data[0] == mark => gossip = true,
                    Some(TransportEvent::BlockRequest { channel, .. }) => { direct += 1; to.respond_block(channel, None) }
                    _ => {}
                },
            }
        }
    })
    .await;
    (gossip, direct)
}

/// A listening node, and a member connected to it through a relay.
async fn pair() -> (H2V4Transport, u16, Keypair, H2V4Transport, Arc<AtomicU8>) {
    let port = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let listen: Multiaddr = format!("/ip4/127.0.0.1/tcp/{port}").parse().unwrap();
    let mut node = H2V4Transport::new(TransportConfig::new(IDENTITY).with_listen_addr(listen)).unwrap();
    let (key, state) = (Keypair::generate_secp256k1(), Arc::new(AtomicU8::new(OPEN)));
    let mut peer = member(&key, relay(port, state.clone()), *node.local_peer_id());
    let both = (passes(&mut peer, &mut node, 0).await, passes(&mut node, &mut peer, 1).await);
    assert_eq!(both, (ALL, ALL), "before the line falls silent");
    (node, port, key, peer, state)
}

const ALL: (bool, usize) = (true, 10);

#[tokio::test(flavor = "multi_thread")]
async fn a_peer_that_dials_again_past_a_silent_link_is_heard() {
    let (mut node, port, key, first, state) = pair().await;

    state.store(SILENT, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(200)).await;
    drop(first);
    let (mut again, silent_at, mut mark) = (member(&key, port, *node.local_peer_id()), tokio::time::Instant::now(), 2);
    loop {
        let both = (passes(&mut again, &mut node, mark).await, passes(&mut node, &mut again, mark + 1).await);
        println!("(gossip, direct of 10) in, out, {:?} after the line fell silent: {both:?}", silent_at.elapsed());
        if both == (ALL, ALL) {
            break;
        }
        assert!(silent_at.elapsed() < Duration::from_secs(45), "still deaf: {both:?}");
        mark += 2;
    }

    state.store(CLOSED, Ordering::SeqCst);
    let after = (passes(&mut again, &mut node, 100).await, passes(&mut node, &mut again, 101).await);
    assert_eq!(after, (ALL, ALL), "after the old connection closed");
}

/// A peer that dials again after 16 s is heard at once.
#[tokio::test(flavor = "multi_thread")]
async fn a_peer_that_dials_again_after_a_silence_is_heard_at_once() {
    let (mut node, port, key, first, state) = pair().await;

    state.store(SILENT, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(200)).await;
    drop(first);
    let _ = tokio::time::timeout(Duration::from_secs(16), async { while node.next_event().await.is_some() {} }).await;

    let mut again = member(&key, port, *node.local_peer_id());
    assert!(passes(&mut again, &mut node, 2).await.0, "gossip in");
    assert_eq!(passes(&mut node, &mut again, 3).await, ALL);
    assert_eq!(passes(&mut again, &mut node, 4).await, ALL);
}

/// A chain that stands still sends nothing, and keeps its connections: the
/// answers to the status requests are heard.
#[tokio::test(flavor = "multi_thread")]
async fn a_chain_that_stands_still_keeps_its_connections() {
    let (mut node, _, _, mut peer, _) = pair().await;
    let _ = tokio::time::timeout(Duration::from_secs(40), async {
        loop {
            let event = tokio::select! { event = node.next_event() => event, event = peer.next_event() => event };
            assert!(!matches!(event, Some(TransportEvent::PeerDisconnected(_))), "closed");
        }
    })
    .await;
}

/// A peer that knows no status says so, and that is heard as well.
#[tokio::test(flavor = "multi_thread")]
async fn a_peer_without_a_status_keeps_its_connection() {
    let mut node = H2V4Transport::new(TransportConfig::new(IDENTITY).with_listen_addr("/ip4/127.0.0.1/tcp/0".parse().unwrap())).unwrap();
    let address = loop {
        if let Some(TransportEvent::Listening(address)) = node.next_event().await {
            break address;
        }
    };
    let mut peer = libp2p::SwarmBuilder::with_new_identity()
        .with_tokio()
        .with_tcp(Default::default(), libp2p::noise::Config::new, libp2p::yamux::Config::default)
        .unwrap()
        .with_behaviour(|key| libp2p::identify::Behaviour::new(libp2p::identify::Config::new("/a/1".into(), key.public())))
        .unwrap()
        .with_swarm_config(|config| config.with_idle_connection_timeout(Duration::from_secs(300)))
        .build();
    peer.dial(address).unwrap();
    let mut connected = false;
    let _ = tokio::time::timeout(Duration::from_secs(40), async {
        loop {
            tokio::select! {
                _ = futures::StreamExt::next(&mut peer) => {}
                event = node.next_event() => {
                    connected |= matches!(event, Some(TransportEvent::PeerConnected(_)));
                    assert!(!matches!(event, Some(TransportEvent::PeerDisconnected(_))), "closed");
                }
            }
        }
    })
    .await;
    assert!(connected);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_line_that_stalls_for_15_s_keeps_its_connection() {
    let (mut node, _, _, mut peer, state) = pair().await;

    state.store(SILENT, Ordering::SeqCst);
    let stalled_at = tokio::time::Instant::now();
    while stalled_at.elapsed() < Duration::from_secs(30) {
        if stalled_at.elapsed() >= Duration::from_secs(15) {
            state.store(OPEN, Ordering::SeqCst);
        }
        let event = tokio::select! {
            event = node.next_event() => event,
            event = peer.next_event() => event,
            () = tokio::time::sleep(Duration::from_millis(200)) => None,
        };
        assert!(!matches!(event, Some(TransportEvent::PeerDisconnected(_))), "closed after {:?}", stalled_at.elapsed());
    }
    let after = (passes(&mut peer, &mut node, 2).await, passes(&mut node, &mut peer, 3).await);
    assert_eq!(after, (ALL, ALL));
}
