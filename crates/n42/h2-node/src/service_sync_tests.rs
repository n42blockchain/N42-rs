// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The range catch-up's speed and pipeline (sync standard S2/S5), over two
//! or more real services on loopback.

use super::*;

/// What [`pump_many`] measured.
#[derive(Debug, Default)]
pub(super) struct Pumped {
    /// The longest single `drain_outputs` of the pulling node: how long its
    /// loop could not have handled a vote or a timeout.
    pub(super) max_drain: Duration,
}

/// Pumps `a` and every server until `done`, draining `a` after every event
/// and at once again while it has a range reply left to screen -- as the
/// service's step does on its fast path -- so the harness itself does not
/// pace the pull. A server for which `frozen` says so is neither polled nor
/// drained any more: a peer that stalls.
pub(super) async fn pump_many(
    a: &mut Rig,
    servers: &mut [Rig],
    a_events: &mut Vec<ServiceEvent>,
    secs: u64,
    frozen: impl Fn(usize, &Rig) -> bool,
    mut done: impl FnMut(&Rig, &[ServiceEvent]) -> bool,
) -> Pumped {
    let mut ignored = Vec::new();
    let mut pumped = Pumped::default();
    let result = tokio::time::timeout(Duration::from_secs(secs), async {
        loop {
            if done(a, &a_events[..]) {
                return;
            }
            let live: Vec<bool> = servers.iter().enumerate().map(|(i, s)| !frozen(i, s)).collect();
            let picked = {
                let mut next = Vec::new();
                next.push(Box::pin(async {
                    let event = a.svc.transport.next_event().await.expect("transport a open");
                    (usize::MAX, event)
                })
                    as std::pin::Pin<Box<dyn std::future::Future<Output = (usize, TransportEvent)> + '_>>);
                for (i, server) in servers.iter_mut().enumerate() {
                    if !live[i] {
                        continue;
                    }
                    next.push(Box::pin(async move {
                        let event = server.svc.transport.next_event().await.expect("server transport open");
                        (i, event)
                    }));
                }
                let sleep = tokio::time::sleep(Duration::from_millis(1));
                tokio::pin!(sleep);
                tokio::select! {
                    (picked, _, _) = futures::future::select_all(next) => Some(picked),
                    () = &mut sleep => None,
                }
            };
            if let Some((who, event)) = picked {
                if who == usize::MAX {
                    a.svc.handle_transport_event(event).expect("a handles it");
                } else {
                    // A range request over `/1` or `/2` alike.
                    let kind = if matches!(event, TransportEvent::RangeRequest { .. } | TransportEvent::RangeV2Request { .. }) {
                        "range_request"
                    } else {
                        transport_event_kind(&event)
                    };
                    servers[who].seen.push(kind);
                    servers[who].svc.handle_transport_event(event).expect("server handles it");
                }
            }
            let at = std::time::Instant::now();
            a.svc.drain_outputs(a_events).await.expect("a drains");
            pumped.max_drain = pumped.max_drain.max(at.elapsed());
            for (i, server) in servers.iter_mut().enumerate() {
                if live[i] {
                    server.svc.drain_outputs(&mut ignored).await.expect("server drains");
                }
            }
        }
    })
    .await;
    assert!(result.is_ok(), "the pump did not reach its condition in time: {a_events:?}");
    pumped
}

/// A server holding `blocks` (executed in its layer, committed) that
/// advertises their height.
pub(super) async fn server_with(
    keys: &[BlsSecretKey],
    set: &ValidatorSet,
    blocks: &[(B256, Header, alloy_primitives::Bytes)],
) -> Rig {
    use n42_h2_execution::ExecutionLayer;
    let mut server = node_in(keys, set, 0, None).await;
    for (hash, _, rlp) in blocks {
        let decoded = n42_h2_net::decode_block_rlp_raw(rlp, HeaderProfile::Ethereum).expect("decodes");
        assert_eq!(decoded.block_hash, *hash);
        within(server.el.new_payload(decoded.execution_data())).await.expect("accepted");
    }
    let height = blocks.len() as u64;
    server.svc.transport.set_advertised_height(height);
    server.svc.committed_height = Some(height);
    server
}

/// The pulling node, dialing every server, with an execution layer that
/// spends `np_ms` per `newPayload` and `fcu_ms` per forkchoice, the pipeline
/// on or off.
async fn puller(keys: &[BlsSecretKey], set: &ValidatorSet, servers: &mut [Rig], np_ms: u64, fcu_ms: u64, pipeline: bool) -> Rig {
    let mut a = node_in(keys, set, 0, Some(servers[0].addr.clone())).await;
    for server in servers.iter().skip(1) {
        a.svc.transport.dial(server.addr.clone()).expect("dial");
    }
    a.svc.sync_pipeline = pipeline;
    a.el.set_behaviour(MockBehaviour {
        new_payload_delay: (np_ms > 0).then(|| Duration::from_millis(np_ms)),
        forkchoice_delay: (fcu_ms > 0).then(|| Duration::from_millis(fcu_ms)),
        ..Default::default()
    });
    let want = servers.len();
    let mut ignored = Vec::new();
    pump_many(&mut a, servers, &mut ignored, 30, |_, _| false, |a, _| a.svc.peer_heights.len() >= want).await;
    a
}

fn synced(events: &[ServiceEvent]) -> Option<(u64, bool)> {
    events.iter().rev().find_map(|e| match e {
        ServiceEvent::Synced { height, complete } => Some((*height, *complete)),
        _ => None,
    })
}

/// One catch-up of `count` anchored blocks from `servers_n` servers on
/// loopback. Returns the pull's timing and the pump's measurements.
async fn catch_up_once(
    count: u64,
    servers_n: usize,
    np_ms: u64,
    fcu_ms: u64,
    pipeline: bool,
) -> (crate::sync_pipeline::CatchUpTimes, Pumped, Rig) {
    let (keys, set) = keys(1);
    let builder = node_in(&keys, &set, 0, None).await;
    let blocks = anchored_chain(&builder, count);
    drop(builder);
    let mut servers = Vec::new();
    for _ in 0..servers_n {
        servers.push(server_with(&keys, &set, &blocks).await);
    }
    let mut a = puller(&keys, &set, &mut servers, np_ms, fcu_ms, pipeline).await;
    let mut events = Vec::new();
    let pumped = pump_many(&mut a, &mut servers, &mut events, 120, |_, _| false, |_, events| synced(events).is_some()).await;
    assert_eq!(synced(&events), Some((count - 1, true)), "{events:?}");
    let hashes: Vec<B256> = blocks[..count as usize - 1].iter().map(|b| b.0).collect();
    assert_eq!(executed(&a), hashes, "every anchored block executed once, in order");
    (a.svc.last_catch_up_times.clone().expect("the pull's timing"), pumped, a)
}

fn say(label: &str, times: &crate::sync_pipeline::CatchUpTimes, pumped: &Pumped) {
    let ms = |d: Duration| d.as_millis();
    println!(
        "{label}: executed {} in {} ms = {:.1} blocks/s; requests {} replies {} fetch {} ms (max {}) verify {} ms newPayload {} ms forkchoice {} ms ({} calls); longest loop drain {} ms",
        times.executed,
        ms(times.started.elapsed()),
        times.blocks_per_sec(),
        times.requests,
        times.replies,
        ms(times.fetch),
        ms(times.fetch_max),
        ms(times.verify),
        ms(times.new_payload),
        ms(times.forkchoice),
        times.forkchoices,
        ms(pumped.max_drain),
    );
}

/// RS5 stage 1 and 2: where a catch-up of several hundred blocks spends its
/// time, serial against pipelined, printed. One server for both (the same
/// link), then the pipeline over three; an execution layer at 2 ms per
/// `newPayload` and 1 ms per forkchoice.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_catch_up_of_several_hundred_blocks_serial_against_pipelined() {
    let (serial, serial_pump, _) = catch_up_once(400, 1, 2, 1, false).await;
    say("serial    1 peer ", &serial, &serial_pump);
    let (piped, piped_pump, _) = catch_up_once(400, 1, 2, 1, true).await;
    say("pipelined 1 peer ", &piped, &piped_pump);
    let (piped3, piped3_pump, _) = catch_up_once(400, 3, 2, 1, true).await;
    say("pipelined 3 peers", &piped3, &piped3_pump);
    assert_eq!(serial.executed, 399);
    assert_eq!(piped.executed, 399);
    assert_eq!(serial.forkchoices, 399, "serial: one forkchoice per block");
    assert!(piped.forkchoices < 100, "pipelined: one forkchoice per batch, not per block ({})", piped.forkchoices);
    assert!(piped3.requests >= 4, "ranges spread over the peers ({})", piped3.requests);
}

/// The consensus loop is not held by a pulled block's execution: with an
/// execution layer at 40 ms per block, the serial pull holds one drain for
/// a whole step of blocks, the pipelined one never for long.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_loop_stays_free_while_the_importer_executes_pulled_blocks() {
    let (_, serial, _) = catch_up_once(80, 1, 40, 1, false).await;
    let (_, piped, _) = catch_up_once(80, 1, 40, 1, true).await;
    println!("longest loop drain: serial {} ms, pipelined {} ms", serial.max_drain.as_millis(), piped.max_drain.as_millis());
    assert!(serial.max_drain >= Duration::from_millis(1_000), "serial holds the loop for a step of blocks");
    assert!(piped.max_drain < Duration::from_millis(300), "pipelined: {:?}", piped.max_drain);
}

/// A peer that serves its first range and then stalls: its next range is
/// reassigned to the other peer after its deadline, and every block is
/// still executed once, in height order.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_peer_that_stalls_mid_pull_has_its_range_reassigned_and_order_holds() {
    let (keys, set) = keys(1);
    let builder = node_in(&keys, &set, 0, None).await;
    let count = 600;
    let blocks = anchored_chain(&builder, count);
    drop(builder);
    let mut servers = vec![server_with(&keys, &set, &blocks).await, server_with(&keys, &set, &blocks).await];
    let mut a = puller(&keys, &set, &mut servers, 0, 0, true).await;
    let mut events = Vec::new();
    // Server 1 is frozen once its second range request has arrived: it
    // answered one and never answers the next. Until then server 0 stops at
    // its own second, or a fast one could take every range that is left.
    let stalled = std::cell::Cell::new(false);
    let frozen = |i: usize, s: &Rig| {
        let twice = s.seen.iter().filter(|k| **k == "range_request").count() >= 2;
        if i == 1 {
            stalled.set(twice);
        }
        twice && (i == 1 || !stalled.get())
    };
    pump_many(&mut a, &mut servers, &mut events, 60, frozen, |_, events| synced(events).is_some()).await;
    assert_eq!(synced(&events), Some((count - 1, true)), "{events:?}");
    let hashes: Vec<B256> = blocks[..count as usize - 1].iter().map(|b| b.0).collect();
    assert_eq!(executed(&a), hashes, "every block once, in height order");
    assert_eq!(servers[1].seen.iter().filter(|k| **k == "range_request").count(), 2, "the stalled peer took two ranges");
}

/// A forging peer among honest ones: the forger's chain carries a QC that
/// does not verify from block 150 on. Nothing forged reaches `newPayload`;
/// the forger is refused for the gap and the honest peer's chain is
/// executed in full.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_forging_peer_among_honest_ones_gets_nothing_forged_executed() {
    let (keys, set) = keys(1);
    let builder = node_in(&keys, &set, 0, None).await;
    let count = 300;
    let honest = anchored_chain(&builder, count);
    let mut forged = honest[..149].to_vec();
    let mut parent = forged[148].0;
    for number in 150..=count {
        // Signed over another hash than it names: a forged certificate.
        let qc = header_qc(&builder.svc, &builder.keys, &[0], number - 1, parent, B256::repeat_byte(7));
        let block = block_with_extra(number, parent, number, qc);
        parent = block.0;
        forged.push(block);
    }
    drop(builder);
    let mut servers = vec![server_with(&keys, &set, &honest).await, server_with(&keys, &set, &forged).await];
    let mut a = puller(&keys, &set, &mut servers, 0, 0, true).await;
    let mut events = Vec::new();
    pump_many(&mut a, &mut servers, &mut events, 60, |_, _| false, |_, events| {
        synced(events).is_some_and(|(height, complete)| complete && height == count - 1)
    })
    .await;
    let forged_hashes: HashSet<B256> = forged[149..].iter().map(|b| b.0).collect();
    let ran = executed(&a);
    assert!(ran.iter().all(|h| !forged_hashes.contains(h)), "a forged block reached newPayload");
    let hashes: Vec<B256> = honest[..count as usize - 1].iter().map(|b| b.0).collect();
    let mut seen = HashSet::new();
    let unique: Vec<B256> = ran.into_iter().filter(|h| seen.insert(*h)).collect();
    assert_eq!(unique, hashes, "the honest chain, in order");
}

/// Lazy screening (`N42_SYNC_LAZY_VERIFY`, `docs/P1_CATCHUP_PERF.md`): the
/// same pull executes the same blocks, in order, while verifying the
/// certificates of a small fraction of them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lazy_screening_executes_the_same_chain_verifying_a_fraction() {
    for pipeline in [false, true] {
        let (keys, set) = keys(1);
        let builder = node_in(&keys, &set, 0, None).await;
        let count = 400;
        let blocks = anchored_chain(&builder, count);
        drop(builder);
        let mut servers = vec![server_with(&keys, &set, &blocks).await];
        let mut a = puller(&keys, &set, &mut servers, 0, 0, pipeline).await;
        a.svc.sync_lazy_verify = true;
        let mut events = Vec::new();
        pump_many(&mut a, &mut servers, &mut events, 60, |_, _| false, |_, events| synced(events).is_some()).await;
        assert_eq!(synced(&events), Some((count - 1, true)), "{events:?}");
        let hashes: Vec<B256> = blocks[..count as usize - 1].iter().map(|b| b.0).collect();
        assert_eq!(executed(&a), hashes, "every anchored block once, in order (pipeline {pipeline})");
        let times = a.svc.last_catch_up_times.clone().expect("the pull's timing");
        assert!(times.checked > 0 && times.checked * 8 <= count, "verified {} of {count}", times.checked);
    }
}

/// Lazy screening against forgers: a chain whose certificates stop
/// verifying at block 150, and one forged from block 2, each beside an
/// honest peer. Nothing forged reaches `newPayload` (the unverified blocks
/// wait for an anchor a forged chain cannot carry), and the honest chain is
/// executed in full.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lazy_screening_executes_nothing_a_forger_served() {
    for first_forged in [150u64, 2] {
        let (keys, set) = keys(1);
        let builder = node_in(&keys, &set, 0, None).await;
        let count = 300;
        let honest = anchored_chain(&builder, count);
        let mut forged = honest[..first_forged as usize - 1].to_vec();
        let mut parent = forged[first_forged as usize - 2].0;
        for number in first_forged..=count {
            let qc = header_qc(&builder.svc, &builder.keys, &[0], number - 1, parent, B256::repeat_byte(7));
            let block = block_with_extra(number, parent, number, qc);
            parent = block.0;
            forged.push(block);
        }
        drop(builder);
        let mut servers = vec![server_with(&keys, &set, &forged).await, server_with(&keys, &set, &honest).await];
        let mut a = puller(&keys, &set, &mut servers, 0, 0, true).await;
        a.svc.sync_lazy_verify = true;
        let mut events = Vec::new();
        pump_many(&mut a, &mut servers, &mut events, 60, |_, _| false, |_, events| {
            synced(events).is_some_and(|(height, complete)| complete && height == count - 1)
        })
        .await;
        let forged_hashes: HashSet<B256> = forged[first_forged as usize - 1..].iter().map(|b| b.0).collect();
        let ran = executed(&a);
        assert!(ran.iter().all(|h| !forged_hashes.contains(h)), "a forged block reached newPayload");
        let hashes: Vec<B256> = honest[..count as usize - 1].iter().map(|b| b.0).collect();
        let mut seen = HashSet::new();
        let unique: Vec<B256> = ran.into_iter().filter(|h| seen.insert(*h)).collect();
        assert_eq!(unique, hashes, "the honest chain, in order (forged from {first_forged})");
    }
}

/// The batched import (`N42_SYNC_BATCH_IMPORT`, `docs/P1_CATCHUP_PERF.md`
/// step 6) beside a forger: the honest chain goes to the execution layer in
/// runs, in order, and no forged block is ever in a run.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn batch_import_runs_the_honest_chain_and_nothing_a_forger_served() {
    for lazy in [false, true] {
        let (keys, set) = keys(1);
        let builder = node_in(&keys, &set, 0, None).await;
        let count = 300;
        let honest = anchored_chain(&builder, count);
        let mut forged = honest[..149].to_vec();
        let mut parent = forged[148].0;
        for number in 150..=count {
            let qc = header_qc(&builder.svc, &builder.keys, &[0], number - 1, parent, B256::repeat_byte(7));
            let block = block_with_extra(number, parent, number, qc);
            parent = block.0;
            forged.push(block);
        }
        drop(builder);
        let mut servers = vec![server_with(&keys, &set, &forged).await, server_with(&keys, &set, &honest).await];
        let mut a = puller(&keys, &set, &mut servers, 0, 0, true).await;
        a.svc.sync_lazy_verify = lazy;
        a.svc.sync_batch_import = true;
        a.el.set_behaviour(MockBehaviour { range_imports: true, new_payload_delay: Some(Duration::from_millis(2)), ..Default::default() });
        let mut events = Vec::new();
        pump_many(&mut a, &mut servers, &mut events, 60, |_, _| false, |_, events| {
            synced(events).is_some_and(|(height, complete)| complete && height == count - 1)
        })
        .await;
        assert!(!a.el.range_imports().is_empty(), "the pull went in runs (lazy {lazy})");
        let forged_hashes: HashSet<B256> = forged[149..].iter().map(|b| b.0).collect();
        let ran = executed(&a);
        assert!(ran.iter().all(|h| !forged_hashes.contains(h)), "a forged block reached the execution layer");
        let hashes: Vec<B256> = honest[..count as usize - 1].iter().map(|b| b.0).collect();
        let mut seen = HashSet::new();
        let unique: Vec<B256> = ran.into_iter().filter(|h| seen.insert(*h)).collect();
        assert_eq!(unique, hashes, "the honest chain, in order (lazy {lazy})");
    }
}

/// A run whose top commit QC is forged (every block past the first carries a
/// QC that does not verify) and no honest peer: under the batched import the
/// execution layer is handed nothing -- no run, no block, no forkchoice to a
/// forged block -- so its head and state are what they were.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_batch_whose_top_qc_is_forged_leaves_the_el_head_and_state_unchanged() {
    let (keys, set) = keys(1);
    let builder = node_in(&keys, &set, 0, None).await;
    let count = 200;
    let honest = anchored_chain(&builder, count);
    let mut forged = honest[..1].to_vec();
    let mut parent = forged[0].0;
    for number in 2..=count {
        let qc = header_qc(&builder.svc, &builder.keys, &[0], number - 1, parent, B256::repeat_byte(7));
        let block = block_with_extra(number, parent, number, qc);
        parent = block.0;
        forged.push(block);
    }
    drop(builder);
    let mut servers = vec![server_with(&keys, &set, &forged).await];
    let mut a = puller(&keys, &set, &mut servers, 0, 0, true).await;
    a.svc.sync_lazy_verify = true;
    a.svc.sync_batch_import = true;
    a.el.set_behaviour(MockBehaviour { range_imports: true, ..Default::default() });
    let before = a.el.calls().len();
    let mut events = Vec::new();
    pump_many(&mut a, &mut servers, &mut events, 30, |_, _| false, |_, events| synced(events).is_some()).await;
    let forged_hashes: HashSet<B256> = forged.iter().map(|b| b.0).collect();
    assert!(a.el.range_imports().is_empty(), "no run reached the execution layer");
    assert!(executed(&a).is_empty(), "no block reached the execution layer: {:?}", executed(&a));
    let heads: Vec<B256> = a.el.calls()[before..]
        .iter()
        .filter_map(|c| if let ElCall::ForkchoiceUpdated(s) = c { Some(s.head_block_hash) } else { None })
        .collect();
    assert!(heads.iter().all(|h| !forged_hashes.contains(h)), "a forkchoice moved to a pulled block: {heads:?}");
}

/// The stall watchdog: an execution layer that stops answering mid-pull
/// leaves the executed head where it is while pulled blocks wait; the
/// pipeline gives up, says so, and the next pull runs serially and
/// finishes once the layer answers again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stalled_importer_falls_back_to_the_serial_pull() {
    let (keys, set) = keys(1);
    let builder = node_in(&keys, &set, 0, None).await;
    let count = 300;
    let blocks = anchored_chain(&builder, count);
    drop(builder);
    let mut servers = vec![server_with(&keys, &set, &blocks).await];
    let mut a = puller(&keys, &set, &mut servers, 0, 0, true).await;
    a.svc.sync_stall = Duration::from_millis(500);
    let gate = Arc::new(tokio::sync::Semaphore::new(50));
    a.el.set_behaviour(MockBehaviour { new_payload_gate: Some(gate.clone()), ..Default::default() });
    let mut events = Vec::new();
    pump_many(&mut a, &mut servers, &mut events, 60, |_, _| false, |_, events| synced(events).is_some()).await;
    assert_eq!(synced(&events).map(|s| s.1), Some(false), "the stalled pull ends incomplete: {events:?}");
    assert!(!a.svc.sync_pipeline, "the pipeline is off after the fallback");
    assert!(a.svc.in_import.is_empty() && a.svc.pulled_importer.is_none());
    gate.add_permits(10_000);
    let mut events = Vec::new();
    pump_many(&mut a, &mut servers, &mut events, 60, |_, _| false, |_, events| {
        synced(events).is_some_and(|(_, complete)| complete)
    })
    .await;
    assert_eq!(synced(&events), Some((count - 1, true)), "{events:?}");
    assert_eq!(a.svc.last_catch_up_times.as_ref().map(|t| t.forkchoices > 0), Some(true));
    let mut seen = HashSet::new();
    let unique: Vec<B256> = executed(&a).into_iter().filter(|h| seen.insert(*h)).collect();
    let hashes: Vec<B256> = blocks[..count as usize - 1].iter().map(|b| b.0).collect();
    assert_eq!(unique, hashes, "the serial pull finished the chain, in order");
}

/// A forging peer inside a pipelined pull: every block it serves past
/// block 1 carries a QC that does not verify. Its range goes to the honest
/// peer and it is excluded for the rest of the pull -- the pull does not
/// end on it: one pull, complete, the honest chain executed once in order.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_forging_peer_inside_a_pipelined_pull_is_excluded_and_the_pull_goes_on() {
    let (keys, set) = keys(1);
    let builder = node_in(&keys, &set, 0, None).await;
    let count = 300;
    let honest = anchored_chain(&builder, count);
    let mut forged = honest[..1].to_vec();
    let mut parent = forged[0].0;
    for number in 2..=count {
        let qc = header_qc(&builder.svc, &builder.keys, &[0], number - 1, parent, B256::repeat_byte(7));
        let block = block_with_extra(number, parent, number, qc);
        parent = block.0;
        forged.push(block);
    }
    drop(builder);
    let mut servers = vec![server_with(&keys, &set, &forged).await, server_with(&keys, &set, &honest).await];
    let forger = peer_of(&servers[0]);
    let mut a = puller(&keys, &set, &mut servers, 0, 0, true).await;
    let mut events = Vec::new();
    pump_many(&mut a, &mut servers, &mut events, 60, |_, _| false, |_, events| synced(events).is_some()).await;
    let pulls = events.iter().filter(|e| matches!(e, ServiceEvent::Synced { .. })).count();
    assert_eq!(pulls, 1, "{events:?}");
    assert_eq!(synced(&events), Some((count - 1, true)), "one pull, complete: {events:?}");
    assert!(a.svc.refused_range_peers.contains_key(&forger), "the forger is refused");
    let hashes: Vec<B256> = honest[..count as usize - 1].iter().map(|b| b.0).collect();
    assert_eq!(executed(&a), hashes, "the honest chain, each block once, in order");
}

/// Sync standard §6.3: a server meters each peer's range bytes with a
/// token bucket (64 MiB/s, burst 256 MiB). An ordinary catch-up stays far
/// inside it and is never refused; a greedy peer asking for the same range
/// over and over from a server whose bucket is small is refused as busy
/// once its bucket is spent, while another peer is still served.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_greedy_peer_is_throttled_by_its_byte_rate_and_an_ordinary_catch_up_is_not() {
    let (keys, set) = keys(1);
    let builder = node_in(&keys, &set, 0, None).await;
    let count = 300;
    let blocks = anchored_chain(&builder, count);
    drop(builder);
    let mut servers = vec![server_with(&keys, &set, &blocks).await];
    let mut a = puller(&keys, &set, &mut servers, 0, 0, true).await;
    let mut events = Vec::new();
    pump_many(&mut a, &mut servers, &mut events, 60, |_, _| false, |_, events| synced(events).is_some()).await;
    assert_eq!(synced(&events), Some((count - 1, true)), "{events:?}");
    assert_eq!(servers[0].svc.range_rate_limited, 0, "an ordinary catch-up is not throttled");

    // A bucket of 4 KiB refilled at 1 byte/s: the first reply ends where
    // it is spent, the next is refused.
    let mut b = servers.pop().expect("the server");
    b.svc.range_rate = (1.0, 4096.0);
    b.svc.range_buckets.clear();
    let target = peer_of(&b);
    let mut a_events = Vec::new();
    a.svc.pending_imports.clear();
    a.svc.transport.request_range(target, RangeRequest { start: 1, count: 64, step: 1 });
    pump(&mut a, &mut b, (false, true), &mut a_events, |a, _, _| !a.svc.pending_imports.is_empty()).await;
    let first = a.svc.pending_imports[0].2.len();
    assert!((1..64).contains(&first), "cut short at the bucket: {first}");
    for round in 1..=3 {
        a.svc.transport.request_range(target, RangeRequest { start: 1, count: 64, step: 1 });
        pump(&mut a, &mut b, (false, true), &mut a_events, |_, b, _| b.svc.range_rate_limited >= round).await;
    }
    assert_eq!(a.svc.pending_imports.len(), 1, "nothing more served");

    // Another peer has a bucket of its own.
    let mut c = node_in(&keys, &set, 0, Some(b.addr.clone())).await;
    let mut c_events = Vec::new();
    pump(&mut c, &mut b, (false, true), &mut c_events, |c, _, _| c.svc.pending_status.iter().any(|(peer, _)| *peer == target))
        .await;
    c.svc.transport.request_range(target, RangeRequest { start: 1, count: 4, step: 1 });
    pump(&mut c, &mut b, (false, true), &mut c_events, |c, _, _| !c.svc.pending_imports.is_empty()).await;
    assert_eq!(c.svc.pending_imports[0].2.len(), 4, "served in full");
    assert_eq!(b.svc.range_rate_limited, 3);
}

/// Step 7 of `docs/P1_CATCHUP_PERF.md`: with the environment unset, lazy
/// screening and the batched import are on; `0` keeps the eager,
/// block-by-block path selectable.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lazy_screening_and_batch_import_are_on_by_default() {
    const _: () = assert!(crate::sync_pipeline::SYNC_LAZY_VERIFY_DEFAULT && crate::sync_pipeline::SYNC_BATCH_IMPORT_DEFAULT);
    let (keys, set) = keys(1);
    let rig = node_in(&keys, &set, 0, None).await;
    if std::env::var_os(crate::sync_pipeline::SYNC_LAZY_VERIFY_ENV).is_none() {
        assert!(rig.svc.sync_lazy_verify);
    }
    if std::env::var_os(crate::sync_pipeline::SYNC_BATCH_IMPORT_ENV).is_none() {
        assert!(rig.svc.sync_batch_import);
    }
}

/// The parallel prescreen of a reply records the header QCs that verify and
/// nothing of a forged chain, so a forged block still meets the per-block
/// check; eager screening of a reply needs no further BLS work.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_prescreen_records_verified_qcs_and_nothing_forged() {
    let (keys, set) = keys(1);
    let mut rig = node_in(&keys, &set, 0, None).await;
    rig.svc.sync_lazy_verify = false;
    let count = 40;
    let honest = anchored_chain(&rig, count);
    let forged = forged_from(&rig, &honest, 2, count);
    let reply = |blocks: &[(B256, Header, alloy_primitives::Bytes)]| -> std::collections::VecDeque<BlockChunk> {
        chunks(blocks).into()
    };
    rig.svc.prescreen_reply(&reply(&forged[1..]));
    assert!(rig.svc.prescreened_qcs.borrow().is_empty(), "a forged QC is not recorded");
    rig.svc.prescreen_reply(&reply(&honest[1..]));
    assert_eq!(rig.svc.prescreened_qcs.borrow().len(), count as usize - 1, "every honest QC, checked ahead");
    for (_, header, _) in &forged[1..] {
        assert!(rig.svc.sync_anchor_of(header).is_err(), "the per-block check still refuses a forged block");
    }
    for (_, header, _) in &honest[1..] {
        assert!(rig.svc.sync_anchor_of(header).expect("verifies").is_some());
    }
    assert!(rig.svc.prescreened_qcs.borrow().is_empty(), "each taken once");
}

/// The puller with the defaults (lazy screening, batched import) and an
/// execution layer that offers range imports.
async fn default_puller(keys: &[BlsSecretKey], set: &ValidatorSet, servers: &mut [Rig]) -> Rig {
    let mut a = puller(keys, set, servers, 0, 0, true).await;
    a.svc.sync_lazy_verify = crate::sync_pipeline::SYNC_LAZY_VERIFY_DEFAULT;
    a.svc.sync_batch_import = crate::sync_pipeline::SYNC_BATCH_IMPORT_DEFAULT;
    a.el.set_behaviour(MockBehaviour {
        range_imports: true,
        new_payload_delay: Some(Duration::from_millis(2)),
        ..Default::default()
    });
    a
}

/// A chain whose blocks from `first` on carry a certificate that does not
/// verify (signed over another hash than it names).
fn forged_from(builder: &Rig, honest: &[(B256, Header, alloy_primitives::Bytes)], first: u64, count: u64) -> Vec<(B256, Header, alloy_primitives::Bytes)> {
    let mut forged = honest[..first as usize - 1].to_vec();
    let mut parent = forged[first as usize - 2].0;
    for number in first..=count {
        let qc = header_qc(&builder.svc, &builder.keys, &[0], number - 1, parent, B256::repeat_byte(7));
        let block = block_with_extra(number, parent, number, qc);
        parent = block.0;
        forged.push(block);
    }
    forged
}

/// The executed hashes, each once, in first-seen order.
fn executed_once(rig: &Rig) -> Vec<B256> {
    let mut seen = HashSet::new();
    executed(rig).into_iter().filter(|h| seen.insert(*h)).collect()
}

/// Defaults, honest chain: one complete pull, executed in runs, in order,
/// with a fraction of the certificates verified and no peer blamed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_default_pull_runs_an_honest_chain_in_runs() {
    let (keys, set) = keys(1);
    let builder = node_in(&keys, &set, 0, None).await;
    let count = 400;
    let blocks = anchored_chain(&builder, count);
    drop(builder);
    let mut servers = vec![server_with(&keys, &set, &blocks).await];
    let mut a = default_puller(&keys, &set, &mut servers).await;
    let mut events = Vec::new();
    pump_many(&mut a, &mut servers, &mut events, 60, |_, _| false, |_, events| synced(events).is_some()).await;
    assert_eq!(synced(&events), Some((count - 1, true)), "{events:?}");
    let hashes: Vec<B256> = blocks[..count as usize - 1].iter().map(|b| b.0).collect();
    assert_eq!(executed(&a), hashes, "every block once, in order");
    assert!(!a.el.range_imports().is_empty(), "the pull went in runs");
    let times = a.svc.last_catch_up_times.clone().expect("the pull's timing");
    assert!(times.checked > 0 && times.checked * 8 <= count, "verified {} of {count}", times.checked);
    assert!(a.svc.sync_faults.is_empty() && a.svc.refused_range_peers.is_empty());
}

/// Defaults, a forged middle block: the forger serves the honest chain but
/// with block 150 replaced by another block on the same parent, whose own
/// certificate is genuine, so screening alone would pass it. Block 151 does
/// not extend it. The forger is scored, disconnected and refused for the
/// gap; the replacement block never executes; the honest peer finishes the
/// chain.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_forged_middle_block_scores_and_drops_its_peer_and_never_executes() {
    let (keys, set) = keys(1);
    let builder = node_in(&keys, &set, 0, None).await;
    let count = 300;
    let honest = anchored_chain(&builder, count);
    let mut forged = honest.clone();
    let qc = header_qc(&builder.svc, &builder.keys, &[0], 149, honest[148].0, honest[148].0);
    forged[149] = block_with_extra(150, honest[148].0, 1_150, qc);
    assert_ne!(forged[149].0, honest[149].0);
    drop(builder);
    // The forger alone first, so it serves the range holding block 150.
    let mut servers = vec![server_with(&keys, &set, &forged).await];
    let forger = peer_of(&servers[0]);
    let mut a = default_puller(&keys, &set, &mut servers).await;
    let mut events = Vec::new();
    pump_many(&mut a, &mut servers, &mut events, 60, |_, _| false, |_, events| synced(events).is_some()).await;
    assert!(!executed(&a).contains(&forged[149].0), "the forged middle block reached the execution layer");
    assert!(a.svc.sync_faults.get(&forger).is_some_and(|n| *n >= 1), "the forger is scored: {:?}", a.svc.sync_faults);
    assert!(a.svc.refused_range_peers.contains_key(&forger), "and refused for the gap");
    assert!(!a.svc.transport.connected_peer_ids().contains(&forger), "and disconnected");
    // An honest peer finishes the chain.
    servers.push(server_with(&keys, &set, &honest).await);
    a.svc.transport.dial(servers[1].addr.clone()).expect("dial");
    let mut events = Vec::new();
    pump_many(&mut a, &mut servers, &mut events, 60, |_, _| false, |_, events| {
        synced(events).is_some_and(|(height, complete)| complete && height == count - 1)
    })
    .await;
    assert!(!executed(&a).contains(&forged[149].0), "the forged middle block reached the execution layer");
    let hashes: Vec<B256> = honest[..count as usize - 1].iter().map(|b| b.0).collect();
    assert_eq!(executed_once(&a), hashes, "the honest chain, in order");
}

/// Defaults, a forged anchor: every block the forger serves past block 1
/// carries a certificate that does not verify, beside an honest peer. The
/// forger's run fails at its verified block: it is scored and disconnected,
/// the honest peer is not blamed, and nothing forged executes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_forged_anchor_scores_and_drops_its_peer() {
    let (keys, set) = keys(1);
    let builder = node_in(&keys, &set, 0, None).await;
    let count = 300;
    let honest = anchored_chain(&builder, count);
    let forged = forged_from(&builder, &honest, 2, count);
    drop(builder);
    let mut servers = vec![server_with(&keys, &set, &forged).await, server_with(&keys, &set, &honest).await];
    let forger = peer_of(&servers[0]);
    let honest_peer = peer_of(&servers[1]);
    let mut a = default_puller(&keys, &set, &mut servers).await;
    let mut events = Vec::new();
    pump_many(&mut a, &mut servers, &mut events, 60, |_, _| false, |_, events| {
        synced(events).is_some_and(|(height, complete)| complete && height == count - 1)
    })
    .await;
    let forged_hashes: HashSet<B256> = forged[1..].iter().map(|b| b.0).collect();
    assert!(executed(&a).iter().all(|h| !forged_hashes.contains(h)), "a forged block reached the execution layer");
    let hashes: Vec<B256> = honest[..count as usize - 1].iter().map(|b| b.0).collect();
    assert_eq!(executed_once(&a), hashes, "the honest chain, in order");
    assert!(a.svc.sync_faults.get(&forger).is_some_and(|n| *n >= 1), "the forger is scored: {:?}", a.svc.sync_faults);
    assert!(!a.svc.transport.connected_peer_ids().contains(&forger), "and disconnected");
    assert!(!a.svc.sync_faults.contains_key(&honest_peer), "the honest peer is not blamed");
}

/// Defaults, a peer switch: two honest peers, one of which stalls after its
/// first range. Its ranges go to the other; the pull is complete, in runs,
/// every block once in order, and no one is scored for the switch.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_default_pull_survives_a_peer_switch_without_blame() {
    let (keys, set) = keys(1);
    let builder = node_in(&keys, &set, 0, None).await;
    let count = 600;
    let blocks = anchored_chain(&builder, count);
    drop(builder);
    let mut servers = vec![server_with(&keys, &set, &blocks).await, server_with(&keys, &set, &blocks).await];
    let mut a = default_puller(&keys, &set, &mut servers).await;
    let mut events = Vec::new();
    let frozen = |i: usize, s: &Rig| i == 1 && s.seen.iter().filter(|k| **k == "range_request").count() >= 2;
    pump_many(&mut a, &mut servers, &mut events, 60, frozen, |_, events| synced(events).is_some()).await;
    assert_eq!(synced(&events), Some((count - 1, true)), "{events:?}");
    let hashes: Vec<B256> = blocks[..count as usize - 1].iter().map(|b| b.0).collect();
    assert_eq!(executed(&a), hashes, "every block once, in height order");
    assert!(!a.el.range_imports().is_empty(), "the pull went in runs");
    assert!(a.svc.sync_faults.is_empty(), "a stalled peer is not a forger: {:?}", a.svc.sync_faults);
}

/// A listed member's pull from a server without a free place waits there and
/// goes through when places come free: never refused, no deadline missed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_members_pull_waits_at_a_full_server_and_goes_through() {
    let (keys, set) = keys(1);
    let builder = node_in(&keys, &set, 0, None).await;
    let count = 200;
    let blocks = anchored_chain(&builder, count);
    drop(builder);
    let mut servers = vec![server_with(&keys, &set, &blocks).await];
    let mut a = node_in(&keys, &set, 0, Some(servers[0].addr.clone())).await;
    a.svc.sync_pipeline = true;
    assert!(servers[0].svc.view_certs.add_member(peer_of(&a)));
    let slots = [servers[0].svc.range_room.kept.clone(), servers[0].svc.serve_slots.clone()];
    let places: Vec<_> = slots
        .iter()
        .flat_map(|slots| std::iter::from_fn(move || ServeSlot::take(slots, PeerId::random())).take(100))
        .collect();
    let waiting = servers[0].svc.range_room.waiting.clone();
    // Free again 400 ms after the first request began to wait.
    let freed = tokio::spawn(async move {
        while slots_taken(&waiting) == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        tokio::time::sleep(Duration::from_millis(400)).await;
        drop(places);
    });
    let server = peer_of(&servers[0]);
    let (mut events, mut refused) = (Vec::new(), false);
    pump_many(&mut a, &mut servers, &mut events, 60, |_, _| false, |a, events| {
        let pull = a.svc.catch_up.as_ref().and_then(|pull| pull.sched.as_ref());
        refused |= pull.is_some_and(|pull| pull.timeouts(&server) > 0);
        synced(events).is_some()
    })
    .await;
    assert!(freed.is_finished(), "it waited first");
    assert!(!refused, "never refused");
    assert_eq!(synced(&events), Some((count - 1, true)), "one pull, complete: {events:?}");
    let hashes: Vec<B256> = blocks[..count as usize - 1].iter().map(|b| b.0).collect();
    assert_eq!(executed(&a), hashes, "each block once, in order");
}

/// `--consensus.void-views` in the default pull: a peer whose chain lies in
/// the range announces the highest height and answers first; the pull still
/// ends with the other peer's chain, and nobody is charged.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_default_pull_goes_past_a_peer_inside_the_void_views() {
    use n42_h2_consensus::{VoidGate, VoidViews};
    let (keys, set) = keys(1);
    let builder = node_in(&keys, &set, 0, None).await;
    let (head, last_void) = (20usize, 1_000u64);
    let shared = anchored_chain(&builder, head as u64);
    let branch = |first: u64, count: u64| {
        let mut blocks = shared.clone();
        for step in 0..count {
            let parent = blocks.last().expect("a parent");
            let (number, hash) = (parent.1.number, parent.0);
            let view = if step == 0 { head as u64 } else { first + step - 1 };
            let qc = header_qc(&builder.svc, &builder.keys, &[0], view, hash, hash);
            blocks.push(block_with_extra(number + 1, hash, first + step, qc));
        }
        blocks
    };
    let left = branch(head as u64 + 1, 380);
    let good = branch(last_void + 1, 280);
    drop(builder);
    let mut servers = vec![server_with(&keys, &set, &left).await, server_with(&keys, &set, &good).await];
    let left_peer = peer_of(&servers[0]);
    let mut a = default_puller(&keys, &set, &mut servers).await;
    let range = VoidViews::new(head as u64, shared[head - 1].0, head as u64, last_void).expect("a range");
    a.svc.engine.set_void_views(Arc::new(VoidGate::new(range))).expect("nothing is held");
    a.svc = a.svc.with_void_views(false);
    let mut events = Vec::new();
    let want = good.len() as u64 - 1;
    pump_many(&mut a, &mut servers, &mut events, 60, |_, _| false, |a, _| {
        executed(a).contains(&good[want as usize - 1].0)
    })
    .await;
    let hashes: Vec<B256> = good[..want as usize].iter().map(|b| b.0).collect();
    assert_eq!(executed_once(&a), hashes, "the other peer's chain, in order, and nothing of the range");
    assert!(a.svc.is_set_aside(&left_peer), "the first peer was asked");
    assert!(a.svc.sync_faults.is_empty() && a.svc.refused_range_peers.is_empty(), "and not charged");
    assert!(a.svc.transport.connected_peer_ids().contains(&left_peer), "nor disconnected");
}
