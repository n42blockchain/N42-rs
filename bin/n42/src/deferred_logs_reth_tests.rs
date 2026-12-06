// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! [`RethLogSource`] and [`RethCanonUpdate`] on reth's test provider and eth
//! API, against reth's own filter and `append_matching_block_logs`. Every
//! header bloom is all ones, so reth's header gate passes every block and its
//! answer is the ungated reference.

use super::*;
use crate::deferred_logs::{DeferredLogs, Limits};
use alloy_consensus::{Header as EthHeader, Signed, TxLegacy};
use alloy_primitives::{Address, LogData, Signature};
use reth_ethereum_primitives::{Block as EthBlock, BlockBody, Receipt, TransactionSigned, TxType};
use reth_execution_types::{Chain, ExecutionOutcome};
use reth_network_api::noop::NoopNetwork;
use reth_node_ethereum::EthEvmConfig;
use reth_provider::test_utils::MockEthProvider;
use reth_rpc::{EthApiBuilder, EthFilter};
use reth_rpc_eth_api::EthFilterApiServer;
use reth_rpc_eth_types::EthFilterConfig;
use reth_transaction_pool::noop::NoopTransactionPool;
use std::sync::atomic::AtomicBool;

const A: Address = Address::repeat_byte(0xaa);
const B: Address = Address::repeat_byte(0xbb);
const T1: B256 = B256::repeat_byte(0x11);
const T2: B256 = B256::repeat_byte(0x22);

fn log(address: Address, topics: &[B256]) -> alloy_primitives::Log {
    alloy_primitives::Log { address, data: LogData::new_unchecked(topics.to_vec(), Default::default()) }
}

fn tx(nonce: u64) -> TransactionSigned {
    let tx = TxLegacy { nonce, gas_limit: 21_000, ..Default::default() };
    Signed::new_unhashed(tx, Signature::test_signature()).into()
}

fn receipt(logs: Vec<alloy_primitives::Log>) -> Receipt {
    Receipt { tx_type: TxType::Legacy, cumulative_gas_used: 21_000, logs, success: true }
}

/// Blocks 1..=3 with all-ones header blooms; block 2 holds three
/// transactions with 2, 0 and 3 logs.
struct Fixture {
    provider: MockEthProvider,
    blocks: Vec<EthBlock>,
    hashes: Vec<B256>,
    receipts: Vec<Vec<Receipt>>,
}

fn fixture() -> Fixture {
    let provider = MockEthProvider::default();
    let receipts = vec![
        vec![],
        vec![
            receipt(vec![log(A, &[T1]), log(B, &[T2])]),
            receipt(vec![]),
            receipt(vec![log(B, &[T1]), log(A, &[T2]), log(A, &[T1, T2])]),
        ],
        vec![],
    ];
    let mut parent = B256::ZERO;
    let mut blocks = Vec::new();
    let mut hashes = Vec::new();
    for (i, block_receipts) in receipts.iter().enumerate() {
        let number = i as u64 + 1;
        let transactions: Vec<_> = if number == 2 { (0..3).map(tx).collect() } else { vec![] };
        let header = EthHeader {
            number,
            parent_hash: parent,
            timestamp: 1_700_000_000 + number * 8,
            logs_bloom: Bloom::repeat_byte(0xff),
            ..Default::default()
        };
        let hash = header.hash_slow();
        let tx_count = transactions.len() as u64;
        let block = EthBlock { header, body: BlockBody { transactions, ommers: vec![], withdrawals: None } };
        provider.add_block(hash, block.clone());
        provider.add_receipts(number, block_receipts.clone());
        provider.add_block_body_indices(
            number,
            reth_db_api::models::StoredBlockBodyIndices { first_tx_num: if number > 2 { 3 } else { 0 }, tx_count },
        );
        parent = hash;
        blocks.push(block);
        hashes.push(hash);
    }
    Fixture { provider, blocks, hashes, receipts }
}

fn filters() -> Vec<Filter> {
    vec![
        Filter::new().address(A),
        Filter::new().address(B),
        Filter::new().event_signature(T1),
        Filter::new().address(A).topic1(T2),
        Filter::new().address(Address::repeat_byte(0xcc)),
    ]
}

/// reth's eth API over the test provider.
macro_rules! eth_api {
    ($provider:expr) => {
        EthApiBuilder::new(
            $provider.clone(),
            NoopTransactionPool::default(),
            NoopNetwork::default(),
            EthEvmConfig::new(reth_chainspec::ChainSpecProvider::chain_spec(&$provider)),
        )
        .build()
    };
}

#[tokio::test(flavor = "multi_thread")]
async fn reth_source_matches_reths_filter() {
    let fixture = fixture();
    let eth = eth_api!(fixture.provider);
    let reference = EthFilter::new(eth.clone(), EthFilterConfig::default(), reth_tasks::Runtime::test());
    let logs = Arc::new(DeferredLogs::new(Arc::new(RethLogSource(eth)), 1, false, Limits::default()));
    let mut found = 0;
    for base in filters() {
        for filter in [base.clone().from_block(1u64).to_block(3u64), base.clone().at_block_hash(fixture.hashes[1])] {
            let expected =
                serde_json::to_value(EthFilterApiServer::logs(&reference, filter.clone()).await.unwrap()).unwrap();
            let ours = {
                let logs = logs.clone();
                let filter = filter.clone();
                tokio::task::spawn_blocking(move || logs.logs(&filter, &AtomicBool::new(false)))
                    .await
                    .unwrap()
                    .unwrap()
            };
            assert_eq!(Value::Array(ours.clone()), expected, "{filter:?}");
            found += ours.len();
        }
    }
    assert!(found > 0);
}

fn recovered(block: &EthBlock) -> RecoveredBlock<EthBlock> {
    let senders = vec![Address::repeat_byte(0x5e); block.body.transactions.len()];
    RecoveredBlock::new_unhashed(block.clone(), senders)
}

#[tokio::test(flavor = "multi_thread")]
async fn canon_updates_match_reths_rendering() {
    let fixture = fixture();
    let eth = eth_api!(fixture.provider);
    let chain = |range: std::ops::Range<usize>| {
        let blocks: Vec<_> = range.clone().map(|i| recovered(&fixture.blocks[i])).collect();
        let outcome = ExecutionOutcome {
            receipts: range.clone().map(|i| fixture.receipts[i].clone()).collect(),
            first_block: range.start as u64 + 1,
            ..Default::default()
        };
        Arc::new(Chain::new(blocks, outcome, Default::default()))
    };
    // Blocks 2 and 3 reverted, then committed again.
    let update = RethCanonUpdate {
        eth: eth.clone(),
        notification: CanonStateNotification::Reorg { old: chain(1..3), new: chain(1..3) },
    };
    let mut filters = filters();
    filters.push(Filter::new());
    let mut found = 0;
    for filter in filters {
        let mut expected = Vec::new();
        for removed in [true, false] {
            for i in 1..3 {
                let block = Arc::new(recovered(&fixture.blocks[i]));
                let header = block.clone_sealed_header();
                append_matching_block_logs(
                    &mut expected,
                    eth.converter(),
                    ProviderOrBlock::<MockEthProvider>::Block(block),
                    &filter,
                    &header,
                    &fixture.receipts[i],
                    removed,
                )
                .unwrap();
            }
        }
        let expected = serde_json::to_value(expected).unwrap();
        let ours = update.matching_logs(&filter);
        assert_eq!(Value::Array(ours.clone()), expected, "{filter:?}");
        found += ours.len();
    }
    assert!(found > 0);
}
