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
    let mut a = H2V4Transport::new(TransportConfig::new(ID).with_listen_addr("/ip4/127.0.0.1/tcp/0".parse().unwrap()))
        .unwrap();
    let addr = listening(&mut a).await.with(libp2p::multiaddr::Protocol::P2p(*a.local_peer_id()));
    let a_id = *a.local_peer_id();
    let mut b = H2V4Transport::new(
        TransportConfig::new(ID).with_listen_addr("/ip4/127.0.0.1/tcp/0".parse().unwrap()).with_peer(addr),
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
