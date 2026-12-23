// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! What the service publishes once a gossip mesh exists: consensus messages
//! on both topics, queued messages flushed, block bodies by push and by
//! topic, and transactions. Two real services over loopback; the receiving
//! side's own handlers decide what arrived.

use super::net_tests::pump;
use super::*;
use crate::tx_source::tests::{ingest_server, MockRpc};
use serde_json::{json, Value};

/// Two members of one four-validator set, connected and meshed.
async fn meshed() -> (Rig, Rig) {
    let (keys, set) = keys(4);
    let mut a = node_in(&keys, &set, 0, None).await;
    let mut b = node_in(&keys, &set, 1, Some(a.addr.clone())).await;
    let mut ignored = Vec::new();
    pump(&mut a, &mut b, (false, false), &mut ignored, |a, b, _| {
        a.svc.transport.mesh_size() > 0 && b.svc.transport.mesh_size() > 0
    })
    .await;
    (a, b)
}

/// Publishes `hash`'s stored body on the block topic until the peer has it.
/// The block topic's mesh forms on its own heartbeat, a little after the v4
/// topic's, and a publish before that is refused (peers then fetch by hash),
/// so the publish is repeated; a duplicate is recognised by id and harmless.
async fn publish_until_held(a: &mut Rig, b: &mut Rig, hash: B256) {
    for _ in 0..60 {
        if b.svc.body_store.contains_key(&hash) {
            return;
        }
        let rlp = a.svc.body_store.get(&hash).expect("the body is stored").to_shared();
        a.svc.send_body(compress_block_rlp(&rlp).expect("snappy"), hash);
        settle(a, b, 150).await;
    }
    assert!(b.svc.body_store.contains_key(&hash), "the body never reached the peer");
}

/// Both transports run for `ms` milliseconds, events handled.
async fn settle(a: &mut Rig, b: &mut Rig, ms: u64) {
    let until = std::time::Instant::now() + Duration::from_millis(ms);
    let mut ignored = Vec::new();
    pump(a, b, (false, false), &mut ignored, move |_, _, _| std::time::Instant::now() >= until).await;
}

#[tokio::test]
async fn a_consensus_message_goes_out_on_the_v4_topic_and_is_heard_by_the_peer() {
    let (mut a, mut b) = meshed().await;
    a.svc.engine.on_timeout().expect("a timeout vote");
    let mut events = Vec::new();
    within(a.svc.drain_outputs(&mut events)).await.expect("drain");
    // Published, or queued if the mesh had no peer for the topic yet; flush
    // until it is out.
    for _ in 0..20 {
        if a.svc.outbox.is_empty() {
            break;
        }
        a.svc.flush_outbox(&mut events);
        settle(&mut a, &mut b, 100).await;
    }
    assert!(a.svc.outbox.is_empty(), "the message left the outbox");
    assert!(events.iter().any(|e| matches!(e, ServiceEvent::Published { view } if *view == 1)), "{events:?}");
    let mut ignored = Vec::new();
    pump(&mut a, &mut b, (false, false), &mut ignored, |_, b, _| b.seen.contains(&"envelope")).await;
}

#[tokio::test]
async fn under_gov5s_profile_consensus_goes_out_on_the_native_topic() {
    let (keys, set) = keys(4);
    let mut a = node_in(&keys, &set, 0, None).await;
    a.svc = a.svc.with_gov5_h2_profile(keys[0].clone());
    let mut b = node_in(&keys, &set, 1, Some(a.addr.clone())).await;
    let mut ignored = Vec::new();
    pump(&mut a, &mut b, (false, false), &mut ignored, |a, b, _| {
        a.svc.transport.mesh_size() > 0 && b.svc.transport.mesh_size() > 0
    })
    .await;
    a.svc.engine.on_timeout().expect("a timeout vote");
    let mut events = Vec::new();
    within(a.svc.drain_outputs(&mut events)).await.expect("drain");
    for _ in 0..20 {
        if a.svc.outbox.is_empty() {
            break;
        }
        a.svc.flush_outbox(&mut events);
        settle(&mut a, &mut b, 100).await;
    }
    assert!(a.svc.outbox.is_empty());
    pump(&mut a, &mut b, (false, false), &mut ignored, |_, b, _| b.seen.contains(&"native")).await;
    assert!(!b.seen.contains(&"envelope"), "a non-Decide message is not also put on the v4 topic");
}

#[tokio::test]
async fn queued_native_consensus_flushes_without_a_v4_mesh() {
    use futures::StreamExt;
    use libp2p::gossipsub::{Behaviour, ConfigBuilder, MessageAuthenticity, ValidationMode};
    let (keys, set) = keys(4);
    let mut a = node_in(&keys, &set, 0, None).await;
    a.svc = a.svc.with_gov5_h2_profile(keys[0].clone());
    a.svc.engine.on_timeout().unwrap();
    let mut events = Vec::new();
    within(a.svc.drain_outputs(&mut events)).await.unwrap();
    assert!(!a.svc.outbox.is_empty());

    let config = ConfigBuilder::default()
        .validation_mode(ValidationMode::Anonymous)
        .build()
        .unwrap();
    let mut peer: libp2p::Swarm<Behaviour> = libp2p::SwarmBuilder::with_existing_identity(
        libp2p::identity::Keypair::generate_secp256k1(),
    )
    .with_tokio()
    .with_tcp(
        Default::default(),
        libp2p::noise::Config::new,
        libp2p::yamux::Config::default,
    )
    .unwrap()
    .with_behaviour(|_| Behaviour::new(MessageAuthenticity::Anonymous, config).unwrap())
    .unwrap()
    .build();
    peer.behaviour_mut()
        .subscribe(&n42_h2_net::topic::fork_scoped_topic(
            ID.genesis_hash,
            "hotstuff_consensus",
        ))
        .unwrap();
    peer.dial(a.addr.clone()).unwrap();
    tokio::time::timeout(Duration::from_secs(15), async {
        while a.svc.transport.native_mesh_size() == 0 {
            tokio::select! {
                event = a.svc.transport.next_event() => {
                    a.svc.handle_transport_event(event.unwrap()).unwrap();
                }
                _ = peer.next() => {}
                _ = tokio::time::sleep(Duration::from_millis(10)) => {}
            }
        }
    })
    .await
    .expect("native mesh forms");
    assert_eq!(
        a.svc.transport.mesh_size(),
        0,
        "peer never subscribed to v4"
    );
    a.svc.flush_outbox(&mut events);
    assert!(
        a.svc.outbox.is_empty(),
        "native messages must not wait for a v4 mesh"
    );
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            tokio::select! {
                event = a.svc.transport.next_event() => {
                    a.svc.handle_transport_event(event.unwrap()).unwrap();
                }
                event = peer.next() => {
                    if matches!(event, Some(libp2p::swarm::SwarmEvent::Behaviour(libp2p::gossipsub::Event::Message { .. }))) {
                        break;
                    }
                }
            }
        }
    }).await.expect("queued native consensus reaches the peer");
}
#[tokio::test]
async fn messages_and_bodies_queued_before_the_mesh_are_sent_when_it_forms() {
    let (keys, set) = keys(4);
    let mut a = node_in(&keys, &set, 0, None).await;
    let mut b = node_in(&keys, &set, 1, Some(a.addr.clone())).await;
    a.svc.engine.on_timeout().expect("a timeout vote");
    let mut events = Vec::new();
    within(a.svc.drain_outputs(&mut events)).await.expect("drain");
    assert_eq!(a.svc.outbox.len(), 1, "no mesh yet: queued");
    let (hash, _, rlp) = block(3, B256::repeat_byte(1));
    a.svc.send_body(compress_block_rlp(&rlp).expect("snappy"), hash);
    assert_eq!(a.svc.body_outbox.len(), 1, "the body is queued too");
    a.svc.flush_outbox(&mut events);
    assert_eq!((a.svc.outbox.len(), a.svc.body_outbox.len()), (1, 1), "an empty mesh sends nothing");

    let mut ignored = Vec::new();
    pump(&mut a, &mut b, (false, false), &mut ignored, |a, b, _| {
        a.svc.transport.mesh_size() > 0 && b.svc.transport.mesh_size() > 0
    })
    .await;
    for _ in 0..20 {
        a.svc.flush_outbox(&mut events);
        if a.svc.outbox.is_empty() && a.svc.body_outbox.is_empty() {
            break;
        }
        settle(&mut a, &mut b, 100).await;
    }
    assert!(a.svc.outbox.is_empty() && a.svc.body_outbox.is_empty());
    pump(&mut a, &mut b, (false, false), &mut ignored, |_, b, _| b.seen.contains(&"envelope")).await;
    a.svc.remember_body(hash, rlp);
    publish_until_held(&mut a, &mut b, hash).await;
    assert!(b.seen.contains(&"block"), "and the body arrived on the block topic");
    assert!(events.iter().any(|e| matches!(e, ServiceEvent::Published { .. })));
}

#[tokio::test]
async fn pool_transactions_are_gossiped_once_and_what_the_fleet_sent_is_not_echoed() {
    let (mut a, mut b) = meshed().await;
    let (t1, t2, t3) = (Bytes::from_static(&[1, 1]), Bytes::from_static(&[2, 2]), Bytes::from_static(&[3, 3]));
    // The transactions topic meshes on its own heartbeat: the publish is
    // repeated until it is heard (a duplicate is recognised by id).
    for _ in 0..60 {
        if b.svc.inbound_transactions.len() >= 2 {
            break;
        }
        a.svc.publish_transactions(vec![t1.clone(), t2.clone()]);
        settle(&mut a, &mut b, 150).await;
    }
    assert_eq!(Vec::from(b.svc.inbound_transactions.clone()), vec![t1.clone(), t2.clone()]);
    assert_eq!(b.svc.gossiped_transactions.len(), 2, "B remembers what it heard");

    // t1 is known to have come from the fleet: only t3 goes out.
    a.svc.gossiped_transactions.push_back(keccak256(&t1));
    for _ in 0..60 {
        if b.svc.inbound_transactions.len() >= 3 {
            break;
        }
        a.svc.publish_transactions(vec![t1.clone(), t3.clone()]);
        settle(&mut a, &mut b, 150).await;
    }
    settle(&mut a, &mut b, 300).await;
    assert_eq!(Vec::from(b.svc.inbound_transactions.clone()), vec![t1.clone(), t2, t3], "t1 was not sent a second time");

    // A batch of nothing but echoes publishes nothing at all.
    let before = b.svc.inbound_transactions.len();
    a.svc.publish_transactions(vec![t1]);
    settle(&mut a, &mut b, 300).await;
    assert_eq!(b.svc.inbound_transactions.len(), before);
}

#[tokio::test]
async fn a_built_block_reaches_the_peer_by_the_topic_or_by_direct_push() {
    let (mut a, mut b) = meshed().await;
    let built = MockExecutionLayer::built_block(5);
    let mut ignored = Vec::new();

    // The topic: the default.
    a.svc.publish_body(&built.execution_data, built.header.as_ref(), &built.tx_hashes, &built.frame_layout, None);
    assert!(a.svc.body_store.contains_key(&built.hash), "the leader keeps its own body for peers that ask");
    publish_until_held(&mut a, &mut b, built.hash).await;
    assert!(b.seen.contains(&"block"), "arrived on the block topic");
    assert_eq!(b.svc.block_numbers[&built.hash], 5);

    // Direct push to every connected member: the topic is then not used.
    let built = MockExecutionLayer::built_block(6);
    a.svc.direct_push = true;
    let topic_before = b.seen.iter().filter(|k| **k == "block").count();
    a.svc.publish_body(&built.execution_data, built.header.as_ref(), &built.tx_hashes, &built.frame_layout, None);
    pump(&mut a, &mut b, (false, false), &mut ignored, |_, b, _| b.svc.body_store.contains_key(&built.hash)).await;
    settle(&mut a, &mut b, 300).await;
    assert_eq!(b.seen.iter().filter(|k| **k == "block").count(), topic_before, "a push that reached every member skips the topic");
    assert!(b.svc.received_bodies.contains(&built.hash));
}

#[tokio::test]
async fn the_pools_own_transactions_are_polled_and_gossiped_by_the_step() {
    let rpc = MockRpc::start({
        let served = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        move |req| {
            let result = match req["method"].as_str().unwrap_or_default() {
                "eth_newPendingTransactionFilter" => json!("0x1"),
                "eth_getFilterChanges" => {
                    if served.swap(true, std::sync::atomic::Ordering::SeqCst) { json!([]) } else { json!([B256::repeat_byte(9)]) }
                }
                "eth_getRawTransactionByHash" => json!("0x02abcd"),
                _ => json!(null),
            };
            json!({"jsonrpc": "2.0", "id": 1, "result": result})
        }
    })
    .await;
    let (mut a, mut b) = meshed().await;
    a.svc = a.svc.with_transaction_source(rpc.url.clone());
    assert!(a.svc.outbound_transactions.is_some());
    assert!(a.svc.inbound_forward.is_some());

    // The step publishes the batch the poller found; B's transport hears it.
    let heard = tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            tokio::select! {
                step = a.svc.step() => { step.expect("a step"); }
                event = b.svc.transport.next_event() => {
                    b.svc.handle_transport_event(event.expect("open")).expect("handled");
                    if !b.svc.inbound_transactions.is_empty() {
                        return Vec::from(b.svc.inbound_transactions.clone());
                    }
                }
            }
        }
    })
    .await
    .expect("the pool's transaction was gossiped");
    assert_eq!(heard, vec![Bytes::from_static(&[0x02, 0xab, 0xcd])]);
    assert_eq!(rpc.methods()[0], "eth_newPendingTransactionFilter");
}

#[tokio::test]
async fn gossiped_transactions_heard_by_the_service_are_posted_to_the_pool_or_the_ingest() {
    let rpc = MockRpc::start(|_| json!({"jsonrpc": "2.0", "id": 1, "result": []})).await;
    let mut rig = node(1, 0, None).await;
    rig.svc = rig.svc.with_transaction_source(rpc.url.clone());
    let heard = vec![Bytes::from_static(&[1, 2, 3]), Bytes::from_static(&[4, 5])];
    let data = compress_block_rlp(&encode_tx_batch(&heard).expect("batch")).expect("snappy");
    rig.svc.handle_transport_event(TransportEvent::Transactions { from: None, data: data.clone() }).expect("ok");
    rig.svc.forward_inbound_transactions();
    let posted = tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            if let Some(body) = rpc.bodies().iter().find(|b| b.as_array().is_some_and(|a| a.first().is_some_and(|c| c["method"] == "eth_sendRawTransaction"))) {
                return body.clone();
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("posted to the pool");
    let params: Vec<Value> = posted.as_array().expect("batch").iter().map(|c| c["params"][0].clone()).collect();
    assert_eq!(params, vec![json!(heard[0]), json!(heard[1])]);

    // The ingest replaces the inbound forwarder only.
    let (addr, mut frames) = ingest_server(false).await;
    rig.svc = rig.svc.with_transaction_ingest(addr, 1);
    assert!(rig.svc.outbound_transactions.is_some(), "the outbound direction is untouched");
    rig.svc.handle_transport_event(TransportEvent::Transactions { from: None, data }).expect("ok");
    rig.svc.forward_inbound_transactions();
    let (_, frame) = tokio::time::timeout(Duration::from_secs(20), frames.recv()).await.expect("a frame").expect("open");
    assert_eq!(frame, vec![vec![1, 2, 3], vec![4, 5]]);
}

#[tokio::test]
async fn a_body_channel_gives_the_service_a_receiver_and_announces_its_identity() {
    let rig = node(1, 0, None).await;
    let (_tx, rx) = mpsc::channel(1);
    let pushers = crate::body_channel::BodyPushers::connect(Vec::new());
    let svc = rig.svc.with_body_channel(rx, pushers);
    assert!(svc.body_rx.is_some());
    let pushers = svc.body_pushers.as_ref().expect("kept for pushing");
    assert!(pushers.is_empty(), "no member to push to");
    // With nobody to push to the libp2p push and the topic are what is left.
    let mut svc = svc;
    svc.direct_push = true;
    let sent = svc.push_body(&alloy_primitives::Bytes::from_static(b"body"), None, B256::repeat_byte(1));
    assert!(!sent, "no connected peer: not every member was reached");
}

#[tokio::test]
async fn a_repeated_timeout_reaches_a_late_peer_over_the_direct_protocol() {
    let (keys, set) = keys(4);
    let mut a = node_in(&keys, &set, 0, None).await;
    a.svc = a.svc.with_gov5_h2_profile(keys[0].clone());
    a.svc.engine.on_timeout().unwrap();
    let mut events = Vec::new();
    within(a.svc.drain_outputs(&mut events)).await.unwrap();
    let timeout = a.svc.outbox.last().unwrap().clone();
    let mut b = node_in(&keys, &set, 1, Some(a.addr.clone())).await;
    b.svc = b.svc.with_gov5_h2_profile(keys[1].clone());
    pump(&mut a, &mut b, (false, false), &mut events, |a, b, _| {
        a.svc.transport.native_mesh_size() > 0 && b.svc.transport.native_mesh_size() > 0
    })
    .await;
    a.svc.flush_outbox(&mut events);
    pump(&mut a, &mut b, (false, false), &mut events, |_, b, _| {
        b.seen.contains(&"native")
    })
    .await;
    let envelope = wire_bridge::to_wire(&timeout, ID, B256::ZERO).unwrap();
    assert!(a
        .svc
        .transport
        .publish_native(&envelope.message)
        .unwrap_err()
        .is_already_published());
    let mut late = node_in(&keys, &set, 2, Some(a.addr.clone())).await;
    late.svc = late.svc.with_gov5_h2_profile(keys[2].clone());
    pump(
        &mut a,
        &mut late,
        (false, false),
        &mut events,
        |a, late, _| {
            a.svc
                .transport
                .connected_peer_ids()
                .contains(late.svc.transport.local_peer_id())
                && late.svc.transport.native_mesh_size() > 0
        },
    )
    .await;
    a.svc.publish(timeout, &mut events);
    tokio::time::timeout(
        Duration::from_secs(5),
        pump(
            &mut a,
            &mut late,
            (false, false),
            &mut events,
            |_, late, _| late.seen.contains(&"direct_vote"),
        ),
    )
    .await
    .expect("a gossip duplicate must still retransmit the signed timeout directly");
}

#[tokio::test]
async fn a_peers_timeout_that_came_by_gossip_is_not_published_again() {
    // Mixed rounds: every node relayed each gossiped timeout to the next
    // leader by publishing it again, and gossipsub refused it as a duplicate
    // with a WARN at every node. One that came by gossip is left to gossip;
    // one that did not (a direct copy) is still relayed.
    let (keys, set) = keys(4);
    let mut a = node_in(&keys, &set, 0, None).await;
    a.svc = a.svc.with_gov5_h2_profile(keys[0].clone());
    a.svc.engine.on_timeout().unwrap();
    let mut events = Vec::new();
    within(a.svc.drain_outputs(&mut events)).await.unwrap();
    let timeout = a.svc.outbox.last().unwrap().clone();
    assert!(matches!(timeout, n42_h2_primitives::consensus::ConsensusMessage::Timeout(_)));

    let mut b = node_in(&keys, &set, 1, None).await;
    b.svc = b.svc.with_gov5_h2_profile(keys[1].clone());
    let queued = b.svc.outbox.len();
    b.svc.send_to_validator(2, timeout.clone(), &mut events);
    assert_eq!(b.svc.outbox.len(), queued + 1, "a timeout not seen on gossip is relayed");

    let wire = wire_bridge::to_wire(&timeout, b.svc.identity, B256::ZERO).unwrap();
    b.svc.gossiped_timeouts.note(&wire.message);
    b.svc.send_to_validator(2, timeout, &mut events);
    assert_eq!(b.svc.outbox.len(), queued + 1, "a gossiped timeout is not published again");
}

#[tokio::test]
async fn an_own_timeout_answer_refused_as_a_duplicate_reaches_its_member_directly() {
    // AM42 item 6: this node's own Timeout addressed to one member (its
    // answer to that member's stale Timeout) is refused by gossip as a
    // duplicate within the cache time, so it goes to the member over the
    // vote protocol. A relay of a peer's timeout still is not fanned out
    // (gate 5: one view change must not cost each of n nodes n^2 direct
    // sends); `addressed_duplicate_timeout` leaves a relay to gossip, and a
    // relay this node saw on the topic is not published again (the test
    // above).
    let (keys, set) = keys(4);
    let mut a = node_in(&keys, &set, 0, None).await;
    a.svc = a.svc.with_gov5_h2_profile(keys[0].clone());
    a.svc.engine.on_timeout().unwrap();
    let mut events = Vec::new();
    within(a.svc.drain_outputs(&mut events)).await.unwrap();
    let timeout = a.svc.outbox.last().unwrap().clone();
    let mut b = node_in(&keys, &set, 1, Some(a.addr.clone())).await;
    b.svc = b.svc.with_gov5_h2_profile(keys[1].clone());
    pump(&mut a, &mut b, (false, false), &mut events, |a, b, _| {
        a.svc.transport.native_mesh_size() > 0 && b.svc.transport.native_mesh_size() > 0
    })
    .await;
    a.svc.flush_outbox(&mut events);
    pump(&mut a, &mut b, (false, false), &mut events, |_, b, _| b.seen.contains(&"native")).await;
    let mut late = node_in(&keys, &set, 2, Some(a.addr.clone())).await;
    late.svc = late.svc.with_gov5_h2_profile(keys[2].clone());
    pump(&mut a, &mut late, (false, false), &mut events, |a, late, _| {
        a.svc.transport.connected_peer_ids().contains(late.svc.transport.local_peer_id())
            && late.svc.transport.native_mesh_size() > 0
    })
    .await;
    a.svc.send_to_validator(2, timeout, &mut events);
    let direct = tokio::time::timeout(
        Duration::from_secs(10),
        pump(&mut a, &mut late, (false, false), &mut events, |_, late, _| late.seen.contains(&"direct_vote")),
    )
    .await;
    assert!(direct.is_ok(), "the duplicate answer did not reach its member directly");
}

/// A pool that answers `refuse` with the error `message` and admits
/// everything else, answering each `eth_sendRawTransaction` batch per
/// element; the pending-filter calls of the transaction source get `null`, so
/// that source reports nothing by itself.
async fn pool_answering(refuse: Bytes, message: &'static str) -> MockRpc {
    let refuse = json!(refuse);
    MockRpc::start(move |req| match req.as_array() {
        Some(calls) => json!(calls
            .iter()
            .map(|call| if call["params"][0] == refuse {
                json!({"jsonrpc": "2.0", "id": call["id"], "error": {"code": -32000, "message": message}})
            } else {
                json!({"jsonrpc": "2.0", "id": call["id"], "result": B256::repeat_byte(1)})
            })
            .collect::<Vec<_>>()),
        None => json!({"jsonrpc": "2.0", "id": 1, "result": null}),
    })
    .await
}

#[tokio::test]
async fn a_gossiped_transaction_the_pool_refused_is_gossiped_once_the_pool_admits_it_locally() {
    let refused = Bytes::from_static(&[7, 7, 7]);
    let admitted = Bytes::from_static(&[8, 8]);
    let rpc = pool_answering(refused.clone(), "insufficient funds for gas * price + value").await;
    let (mut a, mut b) = meshed().await;
    b.svc = b.svc.with_transaction_source(rpc.url.clone());

    // B hears both from the fleet and hands them to its pool, which refuses
    // one of them.
    let data = compress_block_rlp(&encode_tx_batch(&[refused.clone(), admitted.clone()]).expect("batch")).expect("snappy");
    b.svc.handle_transport_event(TransportEvent::Transactions { from: None, data }).expect("ok");
    assert!(b.svc.gossiped_transactions.contains(&keccak256(&refused)));
    b.svc.forward_inbound_transactions();
    tokio::time::timeout(Duration::from_secs(20), async {
        while b.svc.gossiped_transactions.contains(&keccak256(&refused)) {
            tokio::time::sleep(Duration::from_millis(10)).await;
            b.svc.forward_inbound_transactions();
        }
    })
    .await
    .expect("the refusal was taken back out");
    assert!(b.svc.gossiped_transactions.contains(&keccak256(&admitted)), "the admitted one stays remembered");

    // The same transaction submitted locally is admitted, and the pending
    // filter hands both over: the refused one goes out, the admitted one is
    // not echoed.
    for _ in 0..60 {
        if a.svc.inbound_transactions.contains(&refused) {
            break;
        }
        b.svc.publish_transactions(vec![refused.clone(), admitted.clone()]);
        settle(&mut a, &mut b, 150).await;
    }
    settle(&mut a, &mut b, 300).await;
    assert_eq!(Vec::from(a.svc.inbound_transactions.clone()), vec![refused], "only the once-refused one was gossiped");
}

#[tokio::test]
async fn a_refusal_takes_back_one_hearing_of_a_transaction_heard_twice() {
    let mut rig = node(1, 0, None).await;
    let (refused_tx, refused_rx) = mpsc::channel(4);
    rig.svc.refused_inbound = Some(refused_rx);
    let (x, y) = (B256::repeat_byte(1), B256::repeat_byte(2));
    rig.svc.gossiped_transactions.extend([x, y, x]);
    // Heard twice: refused the first time, admitted the second.
    refused_tx.try_send(vec![x]).expect("room");
    rig.svc.take_refused_transactions();
    assert_eq!(Vec::from(rig.svc.gossiped_transactions.clone()), vec![y, x], "one hearing of x stays, so it is not echoed");
    // Refused twice (both hearings): x is forgotten.
    refused_tx.try_send(vec![x, x]).expect("room");
    rig.svc.take_refused_transactions();
    assert_eq!(Vec::from(rig.svc.gossiped_transactions.clone()), vec![y]);
}

#[tokio::test]
async fn a_fleet_copy_of_a_locally_admitted_transaction_answered_already_known_is_not_echoed() {
    // T is in B's pool from a local submission; the fleet's copy arrives
    // before B's pending filter reports it, and the pool says "already known".
    let t = Bytes::from_static(&[5, 5, 5]);
    let u = Bytes::from_static(&[6, 6]);
    let rpc = pool_answering(t.clone(), "already known").await;
    let (mut a, mut b) = meshed().await;
    b.svc = b.svc.with_transaction_source(rpc.url.clone());
    let data = compress_block_rlp(&encode_tx_batch(std::slice::from_ref(&t)).expect("batch")).expect("snappy");
    b.svc.handle_transport_event(TransportEvent::Transactions { from: None, data }).expect("ok");
    b.svc.forward_inbound_transactions();
    let posted = |rpc: &MockRpc| rpc.bodies().iter().any(|body| body.is_array());
    tokio::time::timeout(Duration::from_secs(20), async {
        while !posted(&rpc) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("handed to the pool");
    // Give the reply time to come back and be applied, as it would be.
    for _ in 0..30 {
        tokio::time::sleep(Duration::from_millis(10)).await;
        b.svc.forward_inbound_transactions();
    }
    assert!(b.svc.gossiped_transactions.contains(&keccak256(&t)), "already known is not a refusal");

    // The pending filter now reports T with a fresh local U: only U goes out.
    for _ in 0..60 {
        if a.svc.inbound_transactions.contains(&u) {
            break;
        }
        b.svc.publish_transactions(vec![t.clone(), u.clone()]);
        settle(&mut a, &mut b, 150).await;
    }
    settle(&mut a, &mut b, 300).await;
    assert_eq!(Vec::from(a.svc.inbound_transactions.clone()), vec![u], "T was not echoed");
}

/// Under load: `a`'s send queue to its only peer is full, so what `a`
/// publishes reaches nobody, while gossipsub calls the same bytes a repeat
/// for 30 s, and longer while nothing else passes. Each kind is kept until it
/// really goes out, and a Timeout goes directly at once. Runs 40 s:
/// gossipsub's clock cannot be moved.
#[tokio::test]
async fn a_message_refused_with_full_queues_arrives_later() {
    use n42_h2_primitives::consensus::{CommitVote, ConsensusMessage, QuorumCertificate, TimeoutMessage, Vote};
    let (mut a, mut b) = meshed().await;
    let view = a.svc.engine.current_view();
    let signature = a.keys[0].sign(b"not looked at by the transport");
    let block_hash = B256::repeat_byte(0x77);
    let messages = [
        ConsensusMessage::Vote(Vote { view, block_hash, voter: 0, signature: signature.clone() }),
        ConsensusMessage::CommitVote(CommitVote { view, block_hash, voter: 0, signature: signature.clone() }),
        ConsensusMessage::Timeout(TimeoutMessage { view, high_qc: QuorumCertificate::genesis(), sender: 0, signature }),
    ];
    // Nothing is sent while the transport is not polled: the queue fills.
    let mut full = false;
    for n in 0..20_000u32 {
        match a.svc.transport.publish_transactions(n.to_be_bytes().to_vec()) {
            Ok(_) => {}
            Err(err) => {
                assert!(err.is_lost_to_full_queues(), "{err}");
                full = true;
                break;
            }
        }
    }
    assert!(full, "the send queue has a bound");
    b.seen.clear();
    let mut events = Vec::new();
    for message in &messages {
        a.svc.publish(message.clone(), &mut events);
        let envelope = wire_bridge::to_wire(message, ID, B256::ZERO).expect("encodes");
        assert!(a.svc.transport.publish(&envelope).expect_err("refused").is_already_published(), "gossipsub's claim");
    }
    assert!(events.is_empty(), "nothing is reported as published");
    assert_eq!((a.svc.lost_publish.len(), a.svc.outbox.len()), (messages.len(), 0));

    settle(&mut a, &mut b, 6_000).await;
    a.svc.flush_outbox(&mut events);
    assert_eq!(a.svc.lost_publish.len(), messages.len(), "not before the seen time is over");
    assert!(b.seen.contains(&"direct_vote"), "the Timeout went directly");
    assert!(!b.seen.contains(&"envelope"), "by gossip nothing came");

    settle(&mut a, &mut b, 26_000).await;
    a.svc.flush_outbox(&mut events);
    assert_eq!(a.svc.lost_publish.len(), messages.len(), "a silent network: the old ids are still noted");
    assert!(events.is_empty(), "and that is not taken for a success");

    // Anything else that passes makes gossipsub forget what has expired.
    a.svc.transport.publish_transactions(b"something else".to_vec()).expect("published");
    settle(&mut a, &mut b, 2_500).await;
    a.svc.flush_outbox(&mut events);
    assert_eq!(a.svc.lost_publish.len(), 0);
    assert_eq!(events.len(), messages.len(), "each is published now");
    settle(&mut a, &mut b, 3_000).await;
    assert_eq!(b.seen.iter().filter(|kind| **kind == "envelope").count(), messages.len(), "and arrives once");
}
