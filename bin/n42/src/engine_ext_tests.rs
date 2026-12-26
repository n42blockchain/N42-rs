// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The `n42Engine` handlers against a scripted payload service.

use super::*;
use alloy_consensus::{Signed, TxEip1559};
use alloy_primitives::{Address, Signature, TxKind, B256, U256};
use n42_engine_types::N42EngineTypes;
use reth_ethereum_primitives::TransactionSigned;
use reth_payload_builder::{PayloadBuilderError, PayloadServiceCommand};
use std::sync::Arc;
use tokio::sync::mpsc;

#[derive(Clone)]
enum Script {
    Unknown,
    Fails,
    Serves(N42BuiltPayload),
}

fn payload(requests: Option<Vec<Bytes>>, bal: Option<Bytes>) -> N42BuiltPayload {
    let tx = TxEip1559 {
        chain_id: 1,
        gas_limit: 21_000,
        max_fee_per_gas: 10,
        to: TxKind::Call(Address::repeat_byte(2)),
        value: U256::from(1),
        ..Default::default()
    };
    let envelope = n42_tx_types::N42TxEnvelope::from(TransactionSigned::from(Signed::new_unchecked(
        tx,
        Signature::test_signature(),
        B256::repeat_byte(0x61),
    )));
    let block = n42_tx_types::Block {
        header: n42_header::N42Header::from(alloy_consensus::Header { number: 17, ..Default::default() }),
        body: n42_tx_types::BlockBody { transactions: vec![envelope], ommers: Vec::new(), withdrawals: None },
    };
    let recovered = reth_primitives_traits::RecoveredBlock::new_sealed(
        reth_primitives_traits::SealedBlock::seal_slow(block),
        vec![Address::repeat_byte(1)],
    );
    let requests = requests.map(|list| {
        let mut out = alloy_eips::eip7685::Requests::default();
        for (i, bytes) in list.into_iter().enumerate() {
            out.push_request_with_type(i as u8, bytes);
        }
        out
    });
    N42BuiltPayload::new(Arc::new(recovered), U256::ZERO, requests, bal)
}

/// An endpoint whose payload service answers every `Resolve` as scripted.
fn ext(script: Script, raw_endpoint: Option<std::net::SocketAddr>) -> N42EngineExt<N42EngineTypes> {
    let (tx, mut rx) = mpsc::unbounded_channel::<PayloadServiceCommand<N42EngineTypes>>();
    tokio::spawn(async move {
        while let Some(command) = rx.recv().await {
            if let PayloadServiceCommand::Resolve(_, kind, reply) = command {
                assert_eq!(kind, PayloadKind::WaitForPending, "a build in progress is finished, not skipped");
                let _ = match script.clone() {
                    Script::Unknown => reply.send(None),
                    Script::Fails => reply.send(Some(Box::pin(async { Err(PayloadBuilderError::MissingPayload) }))),
                    Script::Serves(payload) => reply.send(Some(Box::pin(async move { Ok(payload) }))),
                };
            }
        }
    });
    N42EngineExt { payloads: PayloadBuilderHandle::new(tx), raw_endpoint, in_memory_blocks: None, persisted_block: None, room: None, ready_transactions: None, committed: None, blocks_by_range: None, import_range: None, includability: None, add_gossiped: None }
}

#[tokio::test]
async fn an_unknown_build_is_null() {
    let ext = ext(Script::Unknown, None);
    assert!(ext.get_payload_raw(PayloadId::new([1; 8])).await.unwrap().is_none());
}

#[tokio::test]
async fn a_failed_build_is_an_internal_error_with_the_builders_message() {
    let ext = ext(Script::Fails, None);
    let err = ext.get_payload_raw(PayloadId::new([1; 8])).await.unwrap_err();
    assert_eq!(err.code(), INTERNAL_ERROR_CODE);
    assert_eq!(err.message(), PayloadBuilderError::MissingPayload.to_string());
}

#[tokio::test]
async fn a_built_block_is_answered_as_rlp_with_its_requests_and_access_list() {
    let built = payload(Some(vec![Bytes::from_static(&[9, 9])]), Some(Bytes::from_static(&[1, 2, 3])));
    let served = ext(Script::Serves(built.clone()), None);
    let raw = served.get_payload_raw(PayloadId::new([2; 8])).await.unwrap().expect("known build");
    assert_eq!(raw.block.as_ref(), alloy_rlp::encode(built.block()).as_slice());
    assert_eq!(raw.requests, Some(vec![Bytes::from_static(&[0, 9, 9])]));
    assert_eq!(raw.block_access_list, Some(Bytes::from_static(&[1, 2, 3])));

    let bare = ext(Script::Serves(payload(None, None)), None);
    let raw = bare.get_payload_raw(PayloadId::new([3; 8])).await.unwrap().expect("known build");
    assert_eq!(raw.requests, None, "no requests before Prague");
    assert_eq!(raw.block_access_list, None);
}

#[tokio::test]
async fn the_payload_endpoint_is_the_raw_channels_address_when_there_is_one() {
    let addr: std::net::SocketAddr = "127.0.0.1:9551".parse().unwrap();
    assert_eq!(ext(Script::Unknown, Some(addr)).payload_endpoint().await.unwrap(), Some("127.0.0.1:9551".to_owned()));
    assert_eq!(ext(Script::Unknown, None).payload_endpoint().await.unwrap(), None);
}

#[tokio::test]
async fn the_unpersisted_block_count_is_served_when_the_node_reads_it() {
    let mut ext = ext(Script::Unknown, None);
    assert_eq!(ext.in_memory_blocks().await.unwrap(), None, "a node that does not read it says null");
    ext.in_memory_blocks = Some(Arc::new(|| 42));
    assert_eq!(ext.in_memory_blocks().await.unwrap(), Some(42));
}

#[tokio::test]
async fn the_persisted_block_is_served_when_the_node_reads_it() {
    let mut ext = ext(Script::Unknown, None);
    assert_eq!(ext.persisted_block().await.unwrap(), None, "a node that does not read it says null");
    ext.persisted_block = Some(Arc::new(|| 1234));
    assert_eq!(ext.persisted_block().await.unwrap(), Some(1234));
}

/// The guard's last look is served, and every poll of a validator counts as a call.
#[tokio::test]
async fn the_room_on_the_disk_is_served_when_the_node_looks() {
    let mut ext = ext(Script::Unknown, None);
    assert_eq!(ext.disk_room().await.unwrap(), None, "a node without the guard says null");
    let room = n42_disk_room::Room { place: "/layer".into(), free_bytes: 5 << 30, limit_bytes: 1 << 30 };
    let shared = Arc::new(crate::room::LayerRoom::seen(room.clone()));
    ext.room = Some(Arc::clone(&shared));
    assert_eq!(ext.disk_room().await.unwrap(), Some(room));
    for poll in 0..3 {
        shared.forget_calls();
        match poll {
            0 => drop(ext.disk_room().await),
            1 => drop(ext.persisted_block().await),
            _ => drop(ext.in_memory_blocks().await),
        }
        assert!(shared.was_called(), "poll {poll}");
    }
}

#[tokio::test]
async fn the_ready_transaction_count_is_null_until_the_node_reads_it() {
    let mut ext = ext(Script::Unknown, None);
    assert_eq!(ext.ready_transactions().await.unwrap(), None);
    let ready = crate::engine_ext::ReadyTransactions { count: 27, state: None };
    ext.ready_transactions = Some(Arc::new(move || ready));
    assert_eq!(ext.ready_transactions().await.unwrap(), Some(ready));
}

#[test]
fn the_ready_state_follows_the_set_and_not_its_order_or_size() {
    use crate::engine_ext::ReadyTransactions;
    use alloy_primitives::B256;
    let [a, b, c] = [1, 2, 4].map(B256::repeat_byte);
    assert_eq!(ReadyTransactions::of([]), ReadyTransactions { count: 0, state: None });
    assert_eq!(ReadyTransactions::of([a, b]), ReadyTransactions::of([b, a]));
    assert_eq!(ReadyTransactions::of([a, b]).count, 2);
    assert_ne!(ReadyTransactions::of([a, b]).state, ReadyTransactions::of([a, c]).state, "one left, one came");
    assert_ne!(ReadyTransactions::of([a]).state, ReadyTransactions::of([a, b]).state);
    // The names the validator reads (`ready_transactions_from`).
    let value = serde_json::to_value(ReadyTransactions::of([a])).unwrap();
    assert_eq!(value, serde_json::json!({"count": 1, "state": a}));
}

#[tokio::test]
async fn the_committed_marker_moves_forward_only_and_only_to_a_canonical_block() {
    use alloy_primitives::B256;
    let hash = |n: u64| B256::from(alloy_primitives::U256::from(0x1000 + n));
    let mut ext = ext(Script::Unknown, None);
    assert_eq!(ext.committed(hash(1), 1).await.unwrap(), None, "a node that keeps no marker says null");
    // Canonical through block 10.
    let head = Arc::new(std::sync::atomic::AtomicU64::new(10));
    let read = head.clone();
    let marker = Arc::new(crate::deferred_logs::CommittedMarker::default());
    ext.committed = Some(crate::engine_ext::marker_writer(marker.clone(), move |n| {
        (n <= read.load(std::sync::atomic::Ordering::SeqCst)).then(|| hash(n))
    }));
    assert_eq!(ext.committed(hash(5), 5).await.unwrap(), Some(5));
    assert_eq!(ext.committed(hash(3), 3).await.unwrap(), Some(5), "a lower number is ignored");
    assert_eq!(ext.committed(hash(5), 5).await.unwrap(), Some(5));
    assert_eq!(marker.ignored(), 2);
    assert_eq!(ext.committed(B256::repeat_byte(7), 7).await.unwrap(), Some(5), "not the canonical block 7");
    assert_eq!(ext.committed(hash(12), 12).await.unwrap(), Some(5), "reth's head is behind: wait");
    head.store(12, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(ext.committed(hash(12), 12).await.unwrap(), Some(12));
    assert_eq!(marker.get(), Some((12, hash(12))));
}

#[tokio::test]
async fn blocks_by_range_is_served_capped_when_the_node_reads_it() {
    let mut ext = ext(Script::Unknown, None);
    assert_eq!(ext.blocks_by_range(1, 4, 1 << 20).await.unwrap(), None, "a node that does not read it says null");
    ext.blocks_by_range =
        Some(Arc::new(|start, count, _max| (start..start + count).map(|n| Bytes::from(vec![n as u8])).collect()));
    let got = ext.blocks_by_range(3, 2, 1 << 20).await.unwrap().unwrap();
    assert_eq!(got, vec![Bytes::from(vec![3u8]), Bytes::from(vec![4u8])]);
    let capped = ext.blocks_by_range(0, 5000, 1 << 20).await.unwrap().unwrap();
    assert_eq!(capped.len() as u64, crate::engine_ext::MAX_BLOCKS_BY_RANGE, "the count is capped");
}

#[tokio::test]
async fn import_range_is_null_when_not_offered_and_refuses_an_oversized_run() {
    let mut ext = ext(Script::Unknown, None);
    assert_eq!(ext.import_range(Vec::new()).await.unwrap(), None, "a node that does not offer it says null");
    ext.import_range = Some(Arc::new(|payloads: Vec<alloy_rpc_types_engine::ExecutionData>| {
        Box::pin(async move { crate::catchup_import::RangeImport { imported: payloads.len() as u64, ..Default::default() } })
    }));
    assert_eq!(ext.import_range(Vec::new()).await.unwrap().map(|out| out.imported), Some(0));
    let too_many = vec![n42_h2_execution::MockExecutionLayer::payload_for(Default::default(), 1); crate::engine_ext::MAX_IMPORT_RANGE + 1];
    let err = ext.import_range(too_many).await.unwrap_err();
    assert_eq!(err.code(), jsonrpsee::types::error::INVALID_PARAMS_CODE);
}

/// The answer's shape `n42_h2_el_rpc::engine::range_import_from` reads (its
/// test reads this same JSON).
#[test]
fn a_range_import_answer_has_the_shape_the_validator_reads() {
    let out = crate::catchup_import::RangeImport {
        imported: 3,
        head: Some(alloy_primitives::B256::with_last_byte(3)),
        refused: Some("block 4: bad".into()),
        ..Default::default()
    };
    let json = serde_json::to_value(&out).unwrap();
    assert_eq!(json["imported"], 3);
    assert_eq!(json["refused"], "block 4: bad");
    assert!(json["unavailable"].is_null());
    assert!(json["timesUs"].is_array());
}

#[tokio::test]
async fn gossiped_transactions_are_answered_in_order_and_only_where_the_node_offers_the_door() {
    let mut ext = ext(Script::Unknown, None);
    let raw = |n: u8| Bytes::from(vec![n]);
    let err = ext.add_gossiped_transactions(vec![raw(1)]).await.unwrap_err();
    assert_eq!(err.code(), jsonrpsee::types::error::METHOD_NOT_FOUND_CODE, "as a node without the method");

    ext.add_gossiped = Some(Arc::new(|transactions| {
        Box::pin(async move { transactions.iter().map(|raw| (raw[0] == 2).then(|| "refused".to_owned())).collect() })
    }));
    let answers = ext.add_gossiped_transactions(vec![raw(1), raw(2), raw(3)]).await.unwrap();
    assert_eq!(answers, [None, Some("refused".to_owned()), None]);

    let err = ext.add_gossiped_transactions(vec![raw(1); MAX_GOSSIP_BATCH + 1]).await.unwrap_err();
    assert_eq!(err.code(), jsonrpsee::types::error::INVALID_PARAMS_CODE);
}
