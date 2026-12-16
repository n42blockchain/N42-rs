// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! `/rpc/consensus_msg/1/ssz_snappy` between two transports: the request
//! arrives undecoded with its peer, the result byte comes back to the
//! sender as an event.

use std::time::Duration;

use alloy_primitives::B256;
use n42_h2_net::{H2V4Transport, TransportConfig, TransportEvent};
use n42_h2_primitives::consensus::H2V4ChainIdentity;

const ID: H2V4ChainIdentity = H2V4ChainIdentity { chain_id: 94, genesis_hash: B256::repeat_byte(9) };

/// A profile-1 transport: the AM42 transport is profile 1's only.
fn p1(config: TransportConfig) -> TransportConfig {
    config.with_profile1(n42_h2_net::Profile1Gossip::new(4, n42_h2_net::HeaderProfile::default()))
}

async fn listening(transport: &mut H2V4Transport) -> libp2p::Multiaddr {
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Some(TransportEvent::Listening(addr)) = transport.next_event().await {
                break addr;
            }
        }
    })
    .await
    .expect("listening")
}

#[tokio::test(flavor = "multi_thread")]
async fn a_message_reaches_the_peer_and_its_result_comes_back() {
    let mut a = H2V4Transport::new(p1(TransportConfig::new(ID)).with_listen_addr("/ip4/127.0.0.1/tcp/0".parse().unwrap()))
        .unwrap();
    let addr = listening(&mut a).await.with(libp2p::multiaddr::Protocol::P2p(*a.local_peer_id()));
    let a_id = *a.local_peer_id();
    let mut b = H2V4Transport::new(
        p1(TransportConfig::new(ID)).with_listen_addr("/ip4/127.0.0.1/tcp/0".parse().unwrap()).with_peer(addr),
    )
    .unwrap();
    let b_id = *b.local_peer_id();
    let envelope = vec![0x42; 300];
    let outcome = tokio::time::timeout(Duration::from_secs(20), async {
        let mut sent = false;
        loop {
            tokio::select! {
                Some(event) = a.next_event() => {
                    if let TransportEvent::ConsensusMsgRequest { peer, bytes, channel } = event {
                        assert_eq!(peer, b_id);
                        assert_eq!(bytes, envelope);
                        a.respond_consensus_msg(channel, 2);
                    }
                }
                Some(event) = b.next_event() => match event {
                    TransportEvent::PeerConnected(peer) if peer == a_id && !sent => {
                        sent = true;
                        b.send_consensus_msg(a_id, envelope.clone());
                    }
                    TransportEvent::ConsensusMsgSent { peer, result, unsupported } => {
                        assert_eq!(peer, a_id);
                        assert!(!unsupported);
                        break result;
                    }
                    _ => {}
                },
            }
        }
    })
    .await
    .expect("the result came back");
    assert_eq!(outcome, Ok(2));
}

fn timeout_envelope(view: u64) -> n42_h2_wire::h2_v4::H2V4Envelope {
    use n42_h2_wire::h2_wire::{H2Message, H2QuorumCertificate, H2Timeout};
    let key = n42_h2_primitives::bls::BlsSecretKey::from_bytes(&[9; 32]).unwrap();
    n42_h2_wire::h2_v4::H2V4Envelope {
        identity: ID,
        changes_hash: B256::ZERO,
        message: H2Message::Timeout(H2Timeout {
            view,
            high_qc: H2QuorumCertificate {
                view: 0,
                block_hash: B256::ZERO,
                aggregate_signature: Vec::new(),
                signers_bitmap: vec![4, 0, 0],
            },
            sender: 1,
            signature: key.sign(&view.to_le_bytes()),
            high_tc: None,
        }),
    }
}

fn timeout_view(event: &TransportEvent) -> Option<u64> {
    match event {
        TransportEvent::Unvalidated { event, .. } => timeout_view(event),
        TransportEvent::Envelope { envelope, .. } => match &envelope.message {
            n42_h2_wire::h2_wire::H2Message::Timeout(t) => Some(t.view),
            _ => None,
        },
        _ => None,
    }
}

/// The amended AM42 rule (n42-52, 2026-12-08): delivery over rpc never
/// suppresses gossip forwarding. Three members in a line, A - B - C, C not
/// connected to A. A sends each Timeout to B over `/rpc/consensus_msg/1`
/// and publishes it once B has answered, so B surely took the rpc copy
/// first; C, two hops away, still hears the Timeout by gossip through B.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_rpc_delivery_does_not_stop_gossip_reaching_two_hops_away() {
    let loopback: libp2p::Multiaddr = "/ip4/127.0.0.1/tcp/0".parse().unwrap();
    let mut b = H2V4Transport::new(p1(TransportConfig::new(ID)).with_listen_addr(loopback)).unwrap();
    let b_id = *b.local_peer_id();
    let b_addr = listening(&mut b).await.with(libp2p::multiaddr::Protocol::P2p(b_id));
    let mut a = H2V4Transport::new(p1(TransportConfig::new(ID)).with_peer(b_addr.clone())).unwrap();
    let a_id = *a.local_peer_id();
    let mut c = H2V4Transport::new(p1(TransportConfig::new(ID)).with_peer(b_addr)).unwrap();
    let c_id = *c.local_peer_id();

    let mut connected = false;
    let mut view = 100u64;
    // Views B took over rpc before any gossip copy of them.
    let mut rpc_first = std::collections::HashSet::new();
    let mut b_gossip = std::collections::HashSet::new();
    let mut in_flight: Option<n42_h2_wire::h2_v4::H2V4Envelope> = None;
    let mut tick = tokio::time::interval(Duration::from_millis(250));
    let heard = tokio::time::timeout(Duration::from_secs(45), async {
        loop {
            tokio::select! {
                Some(event) = a.next_event() => {
                    match event {
                        TransportEvent::PeerConnected(peer) => {
                            assert_ne!(peer, c_id, "A must not be connected to C");
                            connected |= peer == b_id;
                        }
                        TransportEvent::ConsensusMsgSent { result, .. } => {
                            assert_eq!(result, Ok(0));
                            // B has it over rpc: now the gossip publish.
                            if let Some(envelope) = in_flight.take() {
                                let _ = a.publish(&envelope);
                            }
                        }
                        _ => {}
                    }
                }
                Some(event) = b.next_event() => match event {
                    TransportEvent::ConsensusMsgRequest { peer, bytes, channel } => {
                        assert_eq!(peer, a_id);
                        let envelope = n42_h2_wire::h2_v4::decode_envelope(&bytes, ID).expect("decode");
                        if let n42_h2_wire::h2_wire::H2Message::Timeout(t) = &envelope.message
                            && !b_gossip.contains(&t.view)
                        {
                            rpc_first.insert(t.view);
                        }
                        b.respond_consensus_msg(channel, 0);
                    }
                    TransportEvent::PeerConnected(peer) => assert!(peer == a_id || peer == c_id),
                    event => {
                        if let Some(v) = timeout_view(&event) {
                            b_gossip.insert(v);
                        }
                        // B's node: the Timeout verifies (verify before
                        // forward), so B forwards it.
                        if let TransportEvent::Unvalidated { message_id, source, reported: false, .. } = &event {
                            b.report_validation(message_id, source, libp2p::gossipsub::MessageAcceptance::Accept, None, None);
                        }
                    }
                },
                Some(event) = c.next_event() => {
                    if let TransportEvent::PeerConnected(peer) = event {
                        assert_eq!(peer, b_id, "C must not be connected to A");
                    }
                    if let Some(v) = timeout_view(&event)
                        && rpc_first.contains(&v)
                    {
                        break v;
                    }
                }
                _ = tick.tick() => {
                    if connected && in_flight.is_none() {
                        view += 1;
                        let envelope = timeout_envelope(view);
                        a.send_consensus_msg(b_id, n42_h2_wire::h2_v4::encode_envelope(&envelope).unwrap());
                        in_flight = Some(envelope);
                    }
                }
            }
        }
    })
    .await
    .expect("C heard, by gossip through B, a Timeout B had already taken over rpc");
    assert!(heard > 100);
}

/// Off profile 1 the protocol is not spoken at all: a profile-1 sender's
/// request to such a peer fails with `UnsupportedProtocols` (the peer is not
/// asked anything and its connection stays up), and a non-profile-1
/// transport sends nothing.
#[tokio::test(flavor = "multi_thread")]
async fn off_profile1_the_protocol_is_neither_served_nor_sent() {
    let loopback: libp2p::Multiaddr = "/ip4/127.0.0.1/tcp/0".parse().unwrap();
    let mut plain = H2V4Transport::new(TransportConfig::new(ID).with_listen_addr(loopback)).unwrap();
    assert!(!plain.speaks_consensus_msg());
    let plain_id = *plain.local_peer_id();
    let addr = listening(&mut plain).await.with(libp2p::multiaddr::Protocol::P2p(plain_id));
    let mut profile1 = H2V4Transport::new(p1(TransportConfig::new(ID)).with_peer(addr)).unwrap();
    assert!(profile1.speaks_consensus_msg());
    let profile1_id = *profile1.local_peer_id();
    let envelope = vec![0x42; 300];
    let mut sent = false;
    let mut plain_sent = false;
    let outcome = tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            tokio::select! {
                Some(event) = plain.next_event() => match event {
                    TransportEvent::ConsensusMsgRequest { .. } => panic!("served off profile 1"),
                    TransportEvent::ConsensusMsgSent { .. } => panic!("sent off profile 1"),
                    TransportEvent::PeerConnected(peer) if peer == profile1_id && !plain_sent => {
                        plain_sent = true;
                        plain.send_consensus_msg(profile1_id, envelope.clone());
                    }
                    _ => {}
                },
                Some(event) = profile1.next_event() => match event {
                    TransportEvent::ConsensusMsgRequest { .. } => panic!("the non-profile-1 transport sent a request"),
                    TransportEvent::PeerConnected(peer) if peer == plain_id && !sent => {
                        sent = true;
                        profile1.send_consensus_msg(plain_id, envelope.clone());
                    }
                    TransportEvent::ConsensusMsgSent { peer, result, unsupported } => {
                        assert_eq!(peer, plain_id);
                        break (result, unsupported);
                    }
                    _ => {}
                },
            }
        }
    })
    .await
    .expect("the send failed back");
    assert!(outcome.1, "UnsupportedProtocols: {:?}", outcome.0);
    assert!(outcome.0.is_err());
    // No penalty: the connection stays, and both keep running for a while
    // with nothing served or sent on the protocol.
    let _ = tokio::time::timeout(Duration::from_millis(500), async {
        loop {
            tokio::select! {
                Some(event) = plain.next_event() => match event {
                    TransportEvent::ConsensusMsgRequest { .. } | TransportEvent::ConsensusMsgSent { .. } => panic!("off profile 1"),
                    TransportEvent::PeerDisconnected(peer) => panic!("{peer} dropped"),
                    _ => {}
                },
                Some(event) = profile1.next_event() => if let TransportEvent::PeerDisconnected(peer) = event {
                    panic!("{peer} dropped");
                },
            }
        }
    })
    .await;
    assert!(profile1.connected_peer_ids().contains(&plain_id));
}
