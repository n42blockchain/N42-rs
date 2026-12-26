// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! A build on an own block reads the state after that block, also where the
//! consensus keeps the reads the block's own build filed.

use crate::{
    direct_build::{BuildOnOwnRequest, DirectBuilder, ParentExecution},
    gossip_admission::tests::{limit_pool, local},
    hotstuff_consensus::HotStuffConsensus,
    p1_admission::tests::key,
    payload::N42PayloadBuilder,
};
use alloy_consensus::Transaction as _;
use alloy_primitives::{Address, BlockHash, B256, U256};
use alloy_rpc_types_engine::PayloadAttributes;
use n42_consensus_traits::{AposResult, SignerManager};
use n42_header::{N42ChainSpec, N42Header};
use n42_tx_types::{Block, BlockBody, N42Primitives, Receipt};
use reth_chainspec::{ChainSpec, ChainSpecBuilder};
use reth_consensus::{
    Consensus, ConsensusError, FullConsensus, HeaderValidator, ReceiptRootBloom,
};
use reth_ethereum_payload_builder::EthereumBuilderConfig;
use reth_evm::cached::CachedReads;
use reth_execution_types::BlockExecutionResult;
use reth_primitives_traits::{Header, RecoveredBlock, SealedBlock, SealedHeader};
use reth_provider::test_utils::{ExtendedAccount, MockEthProvider};
use reth_transaction_pool::{TransactionOrigin, TransactionPool as _};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

const TIMESTAMP: u64 = 1_800_000_000;

/// The HotStuff rules, with a store for the filed reads.
#[derive(Debug, Clone)]
struct Storing {
    rules: Arc<HotStuffConsensus<N42ChainSpec>>,
    reads: Arc<Mutex<HashMap<BlockHash, CachedReads>>>,
}

impl HeaderValidator<N42Header> for Storing {
    fn validate_header(&self, header: &SealedHeader<N42Header>) -> Result<(), ConsensusError> {
        self.rules.validate_header(header)
    }
    fn validate_header_against_parent(&self, header: &SealedHeader<N42Header>, parent: &SealedHeader<N42Header>) -> Result<(), ConsensusError> {
        self.rules.validate_header_against_parent(header, parent)
    }
}

impl Consensus<Block> for Storing {
    fn validate_body_against_header(&self, body: &BlockBody, header: &SealedHeader<N42Header>) -> Result<(), ConsensusError> {
        Consensus::<Block>::validate_body_against_header(&self.rules, body, header)
    }
    fn validate_block_pre_execution(&self, block: &SealedBlock<Block>) -> Result<(), ConsensusError> {
        Consensus::<Block>::validate_block_pre_execution(&self.rules, block)
    }
    fn prepare(&self, parent: &SealedHeader) -> Result<Header, ConsensusError> {
        Consensus::<Block>::prepare(&self.rules, parent)
    }
    fn seal(&self, header: &mut Header) -> Result<(), ConsensusError> {
        Consensus::<Block>::seal(&self.rules, header)
    }
    fn set_cached_reads(&self, block_hash: BlockHash, cached_reads: CachedReads) -> Result<(), ConsensusError> {
        self.reads.lock().expect("reads").insert(block_hash, cached_reads);
        Ok(())
    }
    fn get_cached_reads(&self, block_hash: BlockHash) -> Result<Option<CachedReads>, ConsensusError> {
        Ok(self.reads.lock().expect("reads").get(&block_hash).cloned())
    }
}

impl FullConsensus<N42Primitives> for Storing {
    fn validate_block_post_execution(
        &self,
        block: &RecoveredBlock<Block>,
        result: &BlockExecutionResult<Receipt>,
        receipt_root_bloom: Option<ReceiptRootBloom>,
        block_access_list_hash: Option<B256>,
    ) -> Result<(), ConsensusError> {
        FullConsensus::<N42Primitives>::validate_block_post_execution(&self.rules, block, result, receipt_root_bloom, block_access_list_hash)
    }
}

impl SignerManager for Storing {
    fn set_signer_key(&self, key: Option<String>) -> AposResult<()> {
        self.rules.set_signer_key(key)
    }
    fn get_signer_address(&self) -> AposResult<Option<Address>> {
        self.rules.get_signer_address()
    }
}

fn chain() -> Arc<ChainSpec> {
    let mut genesis = alloy_genesis::Genesis::default();
    genesis.config.chain_id = crate::p1_admission::tests::CHAIN;
    Arc::new(ChainSpecBuilder::default().chain(crate::p1_admission::tests::CHAIN.into()).genesis(genesis).prague_activated().build())
}

fn attributes(timestamp: u64) -> PayloadAttributes {
    PayloadAttributes {
        timestamp,
        prev_randao: B256::ZERO,
        suggested_fee_recipient: Address::repeat_byte(7),
        withdrawals: Some(Vec::new()),
        parent_beacon_block_root: Some(B256::ZERO),
        slot_number: None,
        target_gas_limit: None,
        mobile_registry_root: None,
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_build_on_an_own_block_never_reads_from_before_it() {
    let sender = key(0x5a);
    let spec = chain();
    let client = MockEthProvider::default().with_chain_spec((*spec).clone());
    client.add_account(sender.address(), ExtendedAccount::new(0, U256::from(10u64).pow(U256::from(20u64))));
    let rules = HotStuffConsensus::new(Arc::new(N42ChainSpec::from(spec.clone()))).expect("the rules");
    let cons = Storing { rules: Arc::new(rules), reads: Arc::default() };
    let pool = limit_pool(16);
    pool.add_transaction(TransactionOrigin::Local, local(&sender, 0)).await.expect("nonce 0");
    let builder = N42PayloadBuilder::new(
        client,
        pool.clone(),
        crate::n42_evm::N42EvmConfig::new(spec),
        EthereumBuilderConfig::new().with_gas_limit(30_000_000),
        cons.clone(),
    );

    let base = SealedHeader::seal_slow(N42Header::from(alloy_consensus::Header {
        number: 1_000_000_000,
        gas_limit: 30_000_000,
        gas_used: 15_000_000,
        base_fee_per_gas: Some(1_000_000_000),
        timestamp: TIMESTAMP - 4,
        withdrawals_root: Some(alloy_consensus::EMPTY_ROOT_HASH),
        parent_beacon_block_root: Some(B256::ZERO),
        blob_gas_used: Some(0),
        excess_blob_gas: Some(0),
        requests_hash: Some(alloy_eips::eip7685::EMPTY_REQUESTS_HASH),
        ..Default::default()
    }));
    let on = |parent: SealedHeader<N42Header>, parent_execution, timestamp| {
        builder
            .build_on_own(BuildOnOwnRequest { parent, parent_execution, attributes: attributes(timestamp), before_pull: None })
            .expect("the build")
    };
    let nonces = |block: &RecoveredBlock<Block>| block.body().transactions.iter().map(|tx| tx.nonce()).collect::<Vec<_>>();

    // The first block: on a parent whose published outputs are none.
    // The store of executions is the process's and keeps few: another test's
    // builds may push this one out before it is read, and then it is built
    // once more.
    let published = ParentExecution::Published { parent_hash: base.hash(), executed: Vec::new(), anchor: base.hash() };
    let (first, execution) = (0..100)
        .find_map(|_| {
            let first = on(base.clone(), published.clone(), TIMESTAMP).recovered_block().clone();
            let (_, execution) = crate::built_executions::find_by_hash(first.hash())?;
            Some((first, execution))
        })
        .expect("the first block's execution");
    assert_eq!(nonces(&first), [0]);
    let filed = cons.get_cached_reads(first.hash()).expect("the store").expect("the first build filed its reads");
    let before = filed.accounts.get(&sender.address()).and_then(|account| account.info.as_ref()).expect("the sender was read");
    assert_eq!(before.nonce, 0, "what is filed is from before the block");

    // The second: nonce 0 is still offered beside nonce 1, and only the state
    // after the first block tells that it is spent.
    pool.add_transaction(TransactionOrigin::Local, local(&sender, 1)).await.expect("nonce 1");
    let parent = SealedHeader::new(first.header().clone(), first.hash());
    let second = on(parent, ParentExecution::Ready(execution), TIMESTAMP + 4).recovered_block().clone();
    assert_eq!(nonces(&second), [1]);
}
