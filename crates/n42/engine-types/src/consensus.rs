// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Which consensus rules a node runs, decided by the chain it is launched on.
//!
//! A genesis that names a `hotstuff` validator set is driven by HotStuff-2
//! over the Engine API and its blocks follow gov5's header profile —
//! [`HotStuffConsensus`]. Any other genesis is an APoS chain — [`APos`].
//! Both are behind one enum so the rest of the node (the payload builder, the
//! miner, the consensus RPC extension) is written once against reth's
//! `Consensus` trait and N42's `SignerManager`, and the choice is made in
//! exactly one place.

use crate::hotstuff_consensus::HotStuffConsensus;
use alloy_consensus::Header;
use alloy_primitives::{Address, BlockHash, B256, U256};
use n42_clique::APos;
use n42_consensus_traits::{AposResult, SignerManager};
use n42_primitives::Snapshot;
use n42_qmdb_reth::HotStuffGenesisConfig;
use n42_header::{N42ChainSpec, N42Header};
use reth_chainspec::ChainSpec;
use reth_consensus::{
    Consensus, ConsensusError, FullConsensus, HeaderConsensusError, HeaderValidator,
    ReceiptRootBloom, TransactionRoot,
};
use n42_tx_types::{Block as EthBlock, BlockBody as EthBlockBody, N42Primitives as EthPrimitives, Receipt};
use reth_execution_types::BlockExecutionResult;
use reth_node_api::FullNodeTypes;
use reth_node_builder::components::ConsensusBuilder;
use reth_node_builder::{BuilderContext, NodeTypes};
use reth_primitives_traits::{RecoveredBlock, SealedBlock, SealedHeader};
use reth_provider::{BlockIdReader, BlockReaderIdExt, HeaderProvider};
use reth_evm::cached::CachedReads;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

/// Combined trait for N42 consensus that includes both FullConsensus and SignerManager.
pub trait N42FullConsensus: FullConsensus<EthPrimitives> + SignerManager {}

// Blanket implementation for any type that implements both traits
impl<T> N42FullConsensus for T where T: FullConsensus<EthPrimitives> + SignerManager {}

/// The bounds APoS puts on its provider; the enum carries them so it can
/// hold an [`APos`] at all.
pub trait ConsensusProvider:
    HeaderProvider<Header: Into<Header>> + BlockIdReader + BlockReaderIdExt + Clone + Unpin + 'static
{
}
impl<T> ConsensusProvider for T where
    T: HeaderProvider<Header: Into<Header>> + BlockIdReader + BlockReaderIdExt + Clone + Unpin + 'static
{
}

/// The consensus rules in force on this node's chain.
pub enum N42Consensus<Provider: ConsensusProvider> {
    /// An APoS (extended Clique) chain: this node seals and validates
    /// signer-authorized blocks itself. Boxed: it is far larger than the
    /// HotStuff variant and is constructed once.
    Apos(Box<APos<Provider, ChainSpec>>),
    /// A HotStuff-2 chain: a validator process drives this node over the
    /// Engine API, and blocks follow gov5's header profile.
    HotStuff(HotStuffConsensus<N42ChainSpec>),
}

impl<Provider: ConsensusProvider> std::fmt::Debug for N42Consensus<Provider> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Apos(apos) => f.debug_tuple("Apos").field(apos).finish(),
            Self::HotStuff(hotstuff) => f.debug_tuple("HotStuff").field(hotstuff).finish(),
        }
    }
}

impl<Provider: ConsensusProvider> N42Consensus<Provider> {
    /// Whether the chain is HotStuff-driven.
    pub const fn is_hotstuff(&self) -> bool {
        matches!(self, Self::HotStuff(_))
    }

    /// [`HotStuffConsensus::prefetch_committee_links`]; nothing on APoS.
    pub fn prefetch_committee_links(&self, parents: &[(u64, alloy_primitives::B256, alloy_primitives::B256)]) {
        if let Self::HotStuff(consensus) = self {
            consensus.prefetch_committee_links(parents);
        }
    }

    /// These rules without the profile-1 header signature checks
    /// ([`HotStuffConsensus::without_header_signatures`]); `None` on an APoS
    /// chain.
    pub fn without_header_signatures(&self) -> Option<Self> {
        match self {
            Self::HotStuff(consensus) => Some(Self::HotStuff(consensus.without_header_signatures())),
            Self::Apos(_) => None,
        }
    }
}

/// Whether `chain_spec` names a HotStuff validator set in its genesis.
pub fn is_hotstuff_chain(chain_spec: &ChainSpec) -> bool {
    HotStuffGenesisConfig::from_genesis(&chain_spec.genesis).is_ok()
}

macro_rules! delegate {
    ($self:ident, $c:ident => $e:expr) => {
        match $self {
            Self::Apos($c) => {
                let $c = $c.as_ref();
                $e
            }
            Self::HotStuff($c) => $e,
        }
    };
}

impl<Provider> HeaderValidator<N42Header> for N42Consensus<Provider>
where
    Provider: ConsensusProvider,
{
    fn validate_header(&self, header: &SealedHeader<N42Header>) -> Result<(), ConsensusError> {
        delegate!(self, c => c.validate_header(header))
    }

    fn validate_header_against_parent(
        &self,
        header: &SealedHeader<N42Header>,
        parent: &SealedHeader<N42Header>,
    ) -> Result<(), ConsensusError> {
        delegate!(self, c => c.validate_header_against_parent(header, parent))
    }

    fn validate_header_range(
        &self,
        headers: &[SealedHeader<N42Header>],
    ) -> Result<(), HeaderConsensusError<N42Header>> {
        delegate!(self, c => c.validate_header_range(headers))
    }
}

impl<Provider> Consensus<EthBlock> for N42Consensus<Provider>
where
    Provider: ConsensusProvider,
{
    fn validate_body_against_header(
        &self,
        body: &EthBlockBody,
        header: &SealedHeader<N42Header>,
    ) -> Result<(), ConsensusError> {
        delegate!(self, c => Consensus::<EthBlock>::validate_body_against_header(c, body, header))
    }

    fn validate_block_pre_execution(&self, block: &SealedBlock<EthBlock>) -> Result<(), ConsensusError> {
        alt_sig_allowed(block)?;
        no_blob_tx_on_native_chain(block)?;
        delegate!(self, c => Consensus::<EthBlock>::validate_block_pre_execution(c, block))
    }

    fn is_transient_error(&self, error: &ConsensusError) -> bool {
        delegate!(self, c => Consensus::<EthBlock>::is_transient_error(c, error))
    }

    fn validate_block_pre_execution_with_tx_root(
        &self,
        block: &SealedBlock<EthBlock>,
        transaction_root: Option<TransactionRoot>,
    ) -> Result<(), ConsensusError> {
        alt_sig_allowed(block)?;
        no_blob_tx_on_native_chain(block)?;
        delegate!(self, c => Consensus::<EthBlock>::validate_block_pre_execution_with_tx_root(c, block, transaction_root))
    }

    fn prepare(&self, parent_header: &SealedHeader) -> Result<Header, ConsensusError> {
        delegate!(self, c => Consensus::<EthBlock>::prepare(c, parent_header))
    }

    fn seal(&self, header: &mut Header) -> Result<(), ConsensusError> {
        delegate!(self, c => Consensus::<EthBlock>::seal(c, header))
    }

    fn set_eth_signer_by_key(&self, eth_signer_key: Option<String>) -> Result<(), ConsensusError> {
        delegate!(self, c => Consensus::<EthBlock>::set_eth_signer_by_key(c, eth_signer_key))
    }

    fn get_eth_signer_address(&self) -> Result<Option<Address>, ConsensusError> {
        delegate!(self, c => Consensus::<EthBlock>::get_eth_signer_address(c))
    }

    fn snapshot(
        &self,
        number: u64,
        hash: B256,
        parents: Option<Vec<Header>>,
    ) -> Result<Snapshot, ConsensusError> {
        delegate!(self, c => Consensus::<EthBlock>::snapshot(c, number, hash, parents))
    }

    fn propose(&self, address: Address, auth: bool) -> Result<(), ConsensusError> {
        delegate!(self, c => Consensus::<EthBlock>::propose(c, address, auth))
    }

    fn discard(&self, address: Address) -> Result<(), ConsensusError> {
        delegate!(self, c => Consensus::<EthBlock>::discard(c, address))
    }

    fn proposals(&self) -> Result<HashMap<Address, bool>, ConsensusError> {
        delegate!(self, c => Consensus::<EthBlock>::proposals(c))
    }

    fn total_difficulty(&self, hash: B256) -> U256 {
        delegate!(self, c => Consensus::<EthBlock>::total_difficulty(c, hash))
    }

    fn wiggle(&self, parent_number: u64, parent_hash: BlockHash, difficulty: U256) -> Duration {
        delegate!(self, c => Consensus::<EthBlock>::wiggle(c, parent_number, parent_hash, difficulty))
    }

    fn set_cached_reads(
        &self,
        block_hash: BlockHash,
        cached_reads: CachedReads,
    ) -> Result<(), ConsensusError> {
        delegate!(self, c => Consensus::<EthBlock>::set_cached_reads(c, block_hash, cached_reads))
    }

    fn get_cached_reads(&self, block_hash: BlockHash) -> Result<Option<CachedReads>, ConsensusError> {
        delegate!(self, c => Consensus::<EthBlock>::get_cached_reads(c, block_hash))
    }
}

/// A block carrying a 0x50 transaction is valid only on a chain whose genesis
/// enables the type (`altSigTx: true`), 0x05 transactions only
/// from the genesis' `pqTxBlock` on and at most [`n42_tx_types::pq_tx_limit`].
fn alt_sig_allowed(block: &SealedBlock<EthBlock>) -> Result<(), ConsensusError> {
    use rayon::prelude::*;
    let falcons = block.body().transactions.par_iter().filter(|tx| tx.as_falcon().is_some()).count() as u64;
    let limit = n42_tx_types::pq_tx_limit(block.number, block.gas_limit);
    if falcons > limit {
        return Err(ConsensusError::Other(Arc::new(std::io::Error::other(format!(
            "{falcons} transactions of type 0x05 in block {}, which may carry {limit}",
            block.number
        )))));
    }
    if !n42_tx_types::alt_sig_enabled() && block.body().transactions().any(|tx| tx.is_alt_sig()) {
        return Err(ConsensusError::Other(Arc::new(std::io::Error::other(
            "0x50 alternative-signature transactions are not enabled on this chain",
        ))));
    }
    Ok(())
}

/// A block carrying a blob (type-3) transaction is invalid on an N42-native
/// chain (`docs/PROTOCOL_CONFORMANCE_2026_11.md` D4; gov5 refuses it in
/// execution and, under deferred execution, in its includability check).
fn no_blob_tx_on_native_chain(block: &SealedBlock<EthBlock>) -> Result<(), ConsensusError> {
    refuse_blob_txs(n42_tx_types::n42_native(), block)
}

/// [`no_blob_tx_on_native_chain`] on a chain that is native or not.
fn refuse_blob_txs(native: bool, block: &SealedBlock<EthBlock>) -> Result<(), ConsensusError> {
    if native && block.body().transactions().any(alloy_eips::Typed2718::is_eip4844) {
        return Err(ConsensusError::Other(Arc::new(std::io::Error::other(n42_tx_types::BLOB_TX_ON_NATIVE_CHAIN))));
    }
    Ok(())
}

impl<Provider> FullConsensus<EthPrimitives> for N42Consensus<Provider>
where
    Provider: ConsensusProvider,
{
    fn validate_block_post_execution(
        &self,
        block: &RecoveredBlock<EthBlock>,
        result: &BlockExecutionResult<Receipt>,
        receipt_root_bloom: Option<ReceiptRootBloom>,
        block_access_list_hash: Option<B256>,
    ) -> Result<(), ConsensusError> {
        delegate!(self, c => FullConsensus::<EthPrimitives>::validate_block_post_execution(
            c, block, result, receipt_root_bloom, block_access_list_hash
        ))
    }
}

impl<Provider> SignerManager for N42Consensus<Provider>
where
    Provider: ConsensusProvider,
{
    fn set_signer_key(&self, key: Option<String>) -> AposResult<()> {
        delegate!(self, c => c.set_signer_key(key))
    }

    fn get_signer_address(&self) -> AposResult<Option<Address>> {
        delegate!(self, c => c.get_signer_address())
    }
}

/// Builds the consensus for the chain the node is launched on.
#[derive(Debug, Default, Clone, Copy)]
pub struct N42ConsensusBuilder;

impl<Node> ConsensusBuilder<Node> for N42ConsensusBuilder
where
    Node: FullNodeTypes<Types: NodeTypes<ChainSpec = N42ChainSpec, Primitives = EthPrimitives>>,
{
    type Consensus = Arc<N42Consensus<<Node as FullNodeTypes>::Provider>>;

    async fn build_consensus(self, ctx: &BuilderContext<Node>) -> eyre::Result<Self::Consensus> {
        let chain_spec = ctx.chain_spec();
        n42_tx_types::set_alt_sig_enabled(reth_chainspec::qmdb::alt_sig_tx_enabled(chain_spec.genesis()));
        n42_tx_types::set_pq_tx_block(
            reth_chainspec::qmdb::pq_tx_block(chain_spec.genesis()).map_err(|err| eyre::eyre!("refusing to start: {err}"))?,
        );
        n42_tx_types::set_n42_native(reth_chainspec::qmdb::is_n42_native(chain_spec.genesis()));
        // Profile 1's body shape (stage H: no verifier entry, no fifth item)
        // for every gov5 body this execution layer decodes.
        n42_h2_consensus::set_profile1_body_rules(reth_chainspec::qmdb::is_profile1(chain_spec.genesis()));
        let consensus = if is_hotstuff_chain(&chain_spec) {
            let consensus = HotStuffConsensus::new(chain_spec)
                .map_err(|err| eyre::eyre!("refusing to start: {err}"))?;
            if let Some(key) = ctx.config().dev.consensus_signer_private_key.clone() {
                consensus.set_signer_key(Some(key))?;
            }
            N42Consensus::HotStuff(consensus)
        } else if crate::hotstuff_consensus::genesis_declares_committee_pool(chain_spec.genesis()) {
            // A committee pool with no HotStuff validator set to run it
            // under: APoS would never check the parent beacon root's link.
            let err = crate::hotstuff_consensus::genesis_committee_pool(chain_spec.genesis())
                .err()
                .map_or_else(|| "the genesis hotstuff block does not read".to_owned(), |err| err.to_string());
            return Err(eyre::eyre!("refusing to start: genesis declares a committee pool, but not a HotStuff chain: {err}"));
        } else {
            N42Consensus::Apos(Box::new(APos::new(
                ctx.provider().clone(),
                chain_spec.inner().clone(),
                ctx.config().dev.consensus_signer_private_key.clone(),
            )))
        };
        Ok(Arc::new(consensus))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_consensus::{Signed, TxEip1559, TxEip4844};
    use alloy_primitives::{Signature, B256};

    fn block_with(txs: Vec<n42_tx_types::N42TxEnvelope>) -> SealedBlock<EthBlock> {
        let body = n42_tx_types::BlockBody { transactions: txs, ommers: Vec::new(), withdrawals: None };
        SealedBlock::seal_slow(n42_tx_types::Block { header: N42Header::default(), body })
    }

    /// D4: a block with a type-3 transaction is invalid on a native chain,
    /// and only there.
    #[test]
    fn a_block_with_a_blob_transaction_is_invalid_on_a_native_chain() {
        let blob = Signed::new_unchecked(TxEip4844 { chain_id: 1143, ..Default::default() }, Signature::test_signature(), B256::ZERO);
        let plain = Signed::new_unchecked(TxEip1559 { chain_id: 1143, ..Default::default() }, Signature::test_signature(), B256::ZERO);
        let eth = |tx: reth_ethereum_primitives::TransactionSigned| n42_tx_types::N42TxEnvelope::from(tx);
        let with_blob = block_with(vec![eth(plain.clone().into()), eth(blob.into())]);
        let without = block_with(vec![eth(plain.into())]);
        let refused = refuse_blob_txs(true, &with_blob).expect_err("refused");
        assert!(refused.to_string().contains(n42_tx_types::BLOB_TX_ON_NATIVE_CHAIN), "{refused}");
        assert!(refuse_blob_txs(true, &without).is_ok());
        assert!(refuse_blob_txs(false, &with_blob).is_ok(), "an Ethereum chain keeps EIP-4844");
    }

    /// 0x05 transactions are valid from `pqTxBlock` on, one for every 80,000
    /// gas of the block's limit, and nowhere on a chain without the key.
    #[test]
    fn a_0x05_transaction_is_valid_from_its_height_on() {
        let tx = n42_tx_types::FalconTx::new(n42_tx_types::TxFalcon::default(), Default::default());
        let at = |number: u64, count: usize| {
            let mut block = block_with(vec![tx.clone().into(); count]).into_block();
            block.header.inner.number = number;
            block.header.inner.gas_limit = 399_999;
            alt_sig_allowed(&SealedBlock::seal_slow(block))
        };
        assert!(at(u64::MAX - 1, 1).is_err(), "no pqTxBlock");
        n42_tx_types::set_pq_tx_block(Some(50));
        assert!(at(49, 1).is_err());
        assert!(at(49, 0).is_ok());
        assert!(at(50, 4).is_ok());
        assert!(at(50, 5).is_err());
        assert_eq!(n42_tx_types::pq_tx_limit(51, 30_000_000), 375);
        n42_tx_types::set_pq_tx_head(48);
        assert!(!n42_tx_types::pq_tx_admitted());
        n42_tx_types::set_pq_tx_head(49);
        assert!(n42_tx_types::pq_tx_admitted());
        n42_tx_types::set_pq_tx_block(None);
        n42_tx_types::set_pq_tx_head(0);
    }
}
