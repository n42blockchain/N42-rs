// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! AM42 transport over a real connection: a Timeout sent on
//! `/rpc/consensus_msg/1/ssz_snappy` reaches the peer as the envelope a
//! gossip copy would be, a corrupted one is rejected, and a same-view repeat
//! inside the window is not handed up again.

use std::time::Duration;

use alloy_primitives::B256;
use libp2p::Multiaddr;
use n42_h2_net::{H2V4Transport, Profile1Gossip, TransportConfig, TransportEvent};
use n42_h2_primitives::consensus::{h2_v4_timeout_signing_message, H2V4ChainIdentity, QuorumCertificate};
use n42_h2_wire::h2_wire::H2Timeout;
use n42_h2_wire::{H2Message, H2V4Envelope};

const IDENTITY: H2V4ChainIdentity = H2V4ChainIdentity { chain_id: 1143, genesis_hash: B256::repeat_byte(0x42) };

async fn listening(transport: &mut H2V4Transport) -> Multiaddr {
    loop {
        match transport.next_event().await {
            Some(TransportEvent::Listening(addr)) => {
                return addr.with(libp2p::multiaddr::Protocol::P2p(*transport.local_peer_id()));
            }
            Some(_) => {}
            None => panic!("transport ended before listening"),
        }
    }
}

fn timeout_bytes(view: u64, corrupt: bool) -> Vec<u8> {
    let key = n42_h2_primitives::BlsSecretKey::key_gen(&[0x21; 32]).expect("a key");
    let signature = key.sign_h2_v4(&h2_v4_timeout_signing_message(IDENTITY, view));
    let sig = signature.to_bytes();
    let envelope = H2V4Envelope {
        identity: IDENTITY,
        changes_hash: B256::ZERO,
        message: H2Message::Timeout(H2Timeout {
            view,
            high_qc: n42_h2_consensus::wire_bridge::qc_to_wire(&QuorumCertificate::genesis()).expect("genesis QC"),
            sender: 2,
            signature,
            high_tc: None,
        }),
    };
    let mut bytes = n42_h2_wire::h2_v4::encode_gossip(&envelope).expect("encodes");
    if corrupt {
        let at = bytes.windows(96).position(|w| w == sig).expect("the signature");
        bytes[at] &= 0x7f;
    }
    bytes
}

#[tokio::test]
async fn a_timeout_sent_directly_arrives_as_its_envelope() {
    let loopback: Multiaddr = "/ip4/127.0.0.1/tcp/0".parse().unwrap();
    let profile1 = Profile1Gossip::new(4, n42_h2_net::HeaderProfile::Ethereum);
    let mut server = H2V4Transport::new(
        TransportConfig::new(IDENTITY).with_listen_addr(loopback.clone()).with_profile1(profile1),
    )
    .unwrap();
    let server_addr = listening(&mut server).await;
    let mut client =
        H2V4Transport::new(TransportConfig::new(IDENTITY).with_listen_addr(loopback).with_peer(server_addr)).unwrap();
    let server_id = *server.local_peer_id();
    let client_id = *client.local_peer_id();

    let client_task = tokio::spawn(async move {
        loop {
            match client.next_event().await {
                Some(TransportEvent::PeerConnected(peer)) if peer == server_id => {
                    // Valid, then the same view again (rate-limited, not
                    // handed up), then a corrupted one of another view.
                    client.send_consensus_msg_to_all(timeout_bytes(100, false));
                    client.send_consensus_msg_to_all(timeout_bytes(100, false));
                    client.send_consensus_msg_to_all(timeout_bytes(101, true));
                }
                Some(_) => {}
                None => return,
            }
        }
    });

    let mut envelopes = Vec::new();
    let mut rejected = false;
    let mut settle: Option<tokio::time::Instant> = None;
    let outcome = tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            if settle.is_some_and(|at| tokio::time::Instant::now() >= at) {
                return;
            }
            let event = tokio::select! {
                event = server.next_event() => event,
                () = tokio::time::sleep(Duration::from_millis(50)) => continue,
            };
            match event {
                Some(TransportEvent::Envelope { from, envelope }) => {
                    assert_eq!(from, Some(client_id));
                    envelopes.push(envelope.message.clone());
                }
                Some(TransportEvent::Rejected { from, .. }) if from == Some(client_id) => rejected = true,
                Some(_) => {}
                None => panic!("server transport ended"),
            }
            if rejected && !envelopes.is_empty() && settle.is_none() {
                // Room for a repeat that should not come.
                settle = Some(tokio::time::Instant::now() + Duration::from_millis(500));
            }
        }
    })
    .await;
    client_task.abort();
    outcome.expect("the requests are answered within the budget");
    assert_eq!(envelopes.len(), 1, "one Timeout handed up: {envelopes:?}");
    assert!(matches!(&envelopes[0], H2Message::Timeout(t) if t.view == 100 && t.sender == 2));
}
