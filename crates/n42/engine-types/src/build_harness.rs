// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Test-only: the node's payload builder (`default_n42_payload`, the serial
//! path a Profile-1 leader runs) over a mock provider and a fixed list of
//! pool transactions, so that a test outside this crate (the follower's
//! includability check lives in `bin/n42`) can drive the real builder.
//!
//! Compiled only under `cfg(test)` or the `test-utils` feature; nothing in a
//! node build reaches it.

use crate::payload::default_n42_payload;
use alloy_primitives::{Address, Bytes, B256, U256};
use n42_tx_types::N42TxEnvelope;
use reth_basic_payload_builder::{BuildArguments, PayloadConfig};
use reth_chainspec::ChainSpec;
use reth_ethereum_engine_primitives::EthPayloadAttributes;
use reth_ethereum_payload_builder::EthereumBuilderConfig;
use reth_primitives_traits::{Recovered, RecoveredBlock, SealedHeader};
use reth_provider::test_utils::{ExtendedAccount, MockEthProvider};
use reth_transaction_pool::{
    error::InvalidPoolTransactionError,
    identifier::{SenderId, TransactionId},
    noop::NoopTransactionPool,
    BestTransactions, PoolTransaction as _, TransactionOrigin, ValidPoolTransaction,
};
use std::{collections::VecDeque, sync::Arc};

type Pooled = crate::N42PooledTransaction;
type Candidate = Arc<ValidPoolTransaction<Pooled>>;

/// The pool's best transactions in the order given; a refusal drops the
/// sender's later transactions, as reth's iterator does.
struct Listed {
    txs: VecDeque<Candidate>,
    refused: Vec<Address>,
}

impl Iterator for Listed {
    type Item = Candidate;
    fn next(&mut self) -> Option<Candidate> {
        loop {
            let tx = self.txs.pop_front()?;
            if !self.refused.contains(&tx.sender()) {
                return Some(tx);
            }
        }
    }
}

impl BestTransactions for Listed {
    fn mark_invalid(&mut self, transaction: &Candidate, _kind: InvalidPoolTransactionError) {
        self.refused.push(transaction.sender());
    }
    fn no_updates(&mut self) {}
    fn skip_blobs(&mut self) {}
    fn set_skip_blobs(&mut self, _skip_blobs: bool) {}
}

/// An account of the parent's post-state.
#[derive(Debug, Clone)]
pub struct HarnessAccount {
    /// Its address.
    pub address: Address,
    /// Its nonce.
    pub nonce: u64,
    /// Its balance.
    pub balance: U256,
    /// Its code, if any.
    pub code: Option<Bytes>,
}

/// One build's inputs.
#[derive(Debug)]
pub struct HarnessBuild<'a> {
    /// The chain.
    pub spec: Arc<ChainSpec>,
    /// The parent's and the builder's gas limit.
    pub gas_limit: u64,
    /// The parent's base fee.
    pub base_fee: u64,
    /// The block's timestamp (the parent is 4 s earlier).
    pub timestamp: u64,
    /// The parent's post-state.
    pub accounts: &'a [HarnessAccount],
    /// The pool's best transactions in order, each with its sender.
    pub txs: Vec<(Address, N42TxEnvelope)>,
}

/// The parent header [`build`] builds on: number 1,000,000,000 (above any
/// height another test marks decided), `gas_limit`, `base_fee`.
pub fn parent_header(gas_limit: u64, base_fee: u64, timestamp: u64) -> SealedHeader<n42_header::N42Header> {
    SealedHeader::seal_slow(n42_header::N42Header::from(alloy_consensus::Header {
        number: 1_000_000_000,
        gas_limit,
        gas_used: gas_limit / 2,
        base_fee_per_gas: Some(base_fee),
        timestamp: timestamp - 4,
        withdrawals_root: Some(alloy_consensus::EMPTY_ROOT_HASH),
        parent_beacon_block_root: Some(B256::ZERO),
        blob_gas_used: Some(0),
        excess_blob_gas: Some(0),
        requests_hash: Some(alloy_eips::eip7685::EMPTY_REQUESTS_HASH),
        ..Default::default()
    }))
}

/// The block the node's payload builder makes from `build.txs` over
/// `build.accounts`, with no transaction-pool updates, no QMDB, no early
/// seal: `default_n42_payload` as the serial path runs it.
pub fn build(build: HarnessBuild<'_>) -> RecoveredBlock<n42_tx_types::Block> {
    let HarnessBuild { spec, gas_limit, base_fee, timestamp, accounts, txs } = build;
    let client = MockEthProvider::default().with_chain_spec((*spec).clone());
    for account in accounts {
        let mut extended = ExtendedAccount::new(account.nonce, account.balance);
        if let Some(code) = &account.code {
            extended = extended.with_bytecode(code.clone());
        }
        client.add_account(account.address, extended);
    }
    let parent = parent_header(gas_limit, base_fee, timestamp);
    let attributes = EthPayloadAttributes {
        timestamp,
        prev_randao: B256::ZERO,
        suggested_fee_recipient: Address::repeat_byte(0xfe),
        withdrawals: Some(Vec::new()),
        parent_beacon_block_root: Some(B256::ZERO),
        slot_number: None,
        target_gas_limit: None,
        mobile_registry_root: None,
    };
    let config = PayloadConfig {
        parent_header: Arc::new(parent),
        parent_block_info: None,
        attributes,
        payload_id: Default::default(),
    };
    let args = BuildArguments::new(Default::default(), None, None, config, Default::default(), None);
    let evm_config = crate::n42_evm::N42EvmConfig::new(spec.clone());
    let mut per_sender: std::collections::HashMap<Address, u64> = Default::default();
    let candidates: VecDeque<Candidate> = txs
        .into_iter()
        .map(|(sender, envelope)| {
            // Pool ids: one per distinct sender, in first-seen order.
            let next = per_sender.len() as u64;
            let id = *per_sender.entry(sender).or_insert(next);
            let nonce = alloy_consensus::Transaction::nonce(&envelope);
            let encoded = alloy_eips::eip2718::Encodable2718::encode_2718_len(&envelope);
            Arc::new(ValidPoolTransaction {
                transaction: Pooled::new(Recovered::new_unchecked(envelope, sender), encoded),
                transaction_id: TransactionId::new(SenderId::from(id), nonce),
                propagate: false,
                timestamp: std::time::Instant::now(),
                origin: TransactionOrigin::External,
                authority_ids: None,
            })
        })
        .collect();
    let listed = Listed { txs: candidates, refused: Vec::new() };
    let consensus = crate::hotstuff_consensus::HotStuffConsensus::new(Arc::new(n42_header::N42ChainSpec::from((*spec).clone())))
        .expect("the genesis committee pool builds");
    let outcome = default_n42_payload(
        evm_config,
        client,
        NoopTransactionPool::<Pooled>::new(),
        EthereumBuilderConfig::new().with_gas_limit(gas_limit),
        args,
        move |_| Box::new(listed) as crate::payload::BestTransactionsIter<NoopTransactionPool<Pooled>>,
        Arc::new(consensus),
        None,
        None,
        None,
    )
    .expect("the build");
    outcome.into_payload().expect("a payload").recovered_block().clone()
}
