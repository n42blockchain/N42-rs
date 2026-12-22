// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! [`LogSource`] over reth's eth API: its provider, its RPC cache, its RPC
//! converter and its blocking-IO permits.
//! Logs are read and rendered as reth's filter reads and renders them (the
//! cache first, `logs_utils::append_matching_block_logs`, which has no bloom
//! gate), minus the header-bloom gate.

use super::{HeaderRef, LogSource, Permit};
use alloy_consensus::BlockHeader;
use alloy_primitives::{Bloom, Sealable, B256};
use alloy_rpc_types::{BlockNumberOrTag, Filter};
use futures::{future::BoxFuture, FutureExt};
use jsonrpsee::types::ErrorObjectOwned;
use reth_primitives_traits::{BlockTy, HeaderTy, ReceiptTy, RecoveredBlock, SealedHeader};
use reth_provider::{BlockIdReader, BlockNumReader, HeaderProvider, ProviderError, ReceiptProvider};
use reth_rpc::eth::filter::EthFilterError;
use reth_rpc_convert::RpcConvert;
use reth_rpc_eth_api::{helpers::blocking_task::SpawnBlocking, EthApiTypes, RpcNodeCore, RpcNodeCoreExt};
use reth_rpc_eth_types::{
    logs_utils::{append_matching_block_logs, ProviderOrBlock},
    EthApiError,
};
use serde_json::Value;
use std::sync::Arc;

fn provider_error(err: ProviderError) -> ErrorObjectOwned {
    EthFilterError::from(err).into()
}

fn to_values<T: serde::Serialize>(logs: Vec<T>) -> Result<Vec<Value>, ErrorObjectOwned> {
    logs.into_iter().map(|log| serde_json::to_value(log).map_err(super::internal)).collect()
}

/// Runs an RPC-cache future from a blocking thread.
fn wait<F: std::future::Future>(future: F) -> F::Output {
    tokio::runtime::Handle::current().block_on(future)
}

/// [`LogSource`] over reth's eth API `Eth`.
#[derive(Debug, Clone)]
pub struct RethLogSource<Eth>(pub Eth);

type Header<Eth> = SealedHeader<HeaderTy<<Eth as RpcNodeCore>::Primitives>>;
type Block<Eth> = Arc<RecoveredBlock<BlockTy<<Eth as RpcNodeCore>::Primitives>>>;

impl<Eth> RethLogSource<Eth>
where
    Eth: RpcNodeCoreExt + EthApiTypes<RpcConvert: RpcConvert<Primitives = Eth::Primitives>> + SpawnBlocking,
{
    fn render(
        &self,
        header: &Header<Eth>,
        receipts: &[ReceiptTy<Eth::Primitives>],
        block: Option<Block<Eth>>,
        filter: &Filter,
    ) -> Result<Vec<Value>, ErrorObjectOwned> {
        let mut logs = Vec::new();
        append_matching_block_logs(
            &mut logs,
            self.0.converter(),
            block.map(ProviderOrBlock::Block).unwrap_or_else(|| ProviderOrBlock::Provider(self.0.provider())),
            filter,
            header,
            receipts,
            false,
        )
        .map_err(Into::<ErrorObjectOwned>::into)?;
        to_values(logs)
    }
}

impl<Eth> LogSource for RethLogSource<Eth>
where
    Eth: RpcNodeCoreExt + EthApiTypes<RpcConvert: RpcConvert<Primitives = Eth::Primitives>> + SpawnBlocking,
{
    fn acquire(&self) -> BoxFuture<'static, Result<Permit, ErrorObjectOwned>> {
        let eth = self.0.clone();
        async move {
            eth.acquire_owned_blocking_io()
                .await
                .map(|permit| Box::new(permit) as Permit)
                .map_err(|_| EthFilterError::InternalError.into())
        }
        .boxed()
    }

    fn best_number(&self) -> Result<u64, ErrorObjectOwned> {
        self.0.provider().best_block_number().map_err(provider_error)
    }

    fn resolve(&self, tag: BlockNumberOrTag) -> Result<Option<u64>, ErrorObjectOwned> {
        self.0.provider().convert_block_number(tag).map_err(provider_error)
    }

    /// The database's last block: what persistence has written.
    fn persisted(&self) -> Result<Option<u64>, ErrorObjectOwned> {
        self.0.provider().last_block_number().map(Some).map_err(provider_error)
    }

    fn check_available(&self, number: u64) -> Result<(), ErrorObjectOwned> {
        let earliest_available = self.0.provider().earliest_block_number().map_err(provider_error)?;
        if number < earliest_available {
            return Err(EthApiError::PrunedHistoryUnavailable { requested: number, earliest_available }.into());
        }
        Ok(())
    }

    fn block_number(&self, hash: B256) -> Result<Option<u64>, ErrorObjectOwned> {
        self.0.provider().block_number(hash).map_err(provider_error)
    }

    fn header_not_found(&self, hash: B256) -> ErrorObjectOwned {
        provider_error(ProviderError::HeaderNotFound(hash.into()))
    }

    /// reth's range read: the headers, each hash from the next header's
    /// `parent_hash` where the next is consecutive, hashed otherwise.
    fn headers(&self, from: u64, to: u64) -> Result<Vec<HeaderRef>, ErrorObjectOwned> {
        let headers = self.0.provider().headers_range(from..=to).map_err(provider_error)?;
        let mut out = Vec::with_capacity(headers.len());
        let mut iter = headers.into_iter().peekable();
        while let Some(header) = iter.next() {
            let number = header.number();
            let hash = match iter.peek() {
                Some(next) if next.number() == number + 1 => next.parent_hash(),
                _ => header.hash_slow(),
            };
            let bloom: Bloom = header.logs_bloom();
            let sealed: Header<Eth> = SealedHeader::new(header, hash);
            out.push(HeaderRef { number, hash, bloom, header: Arc::new(sealed) });
        }
        Ok(out)
    }

    /// reth's range mode: the cached block and receipts when the cache holds
    /// them, the provider's receipts otherwise.
    fn block_logs(&self, header: &HeaderRef, filter: &Filter) -> Result<Vec<Value>, ErrorObjectOwned> {
        let sealed =
            header.header.downcast_ref::<Header<Eth>>().ok_or_else(|| super::internal("foreign header"))?;
        let (block, cached) =
            wait(self.0.cache().maybe_cached_block_and_receipts(header.hash)).map_err(provider_error)?;
        let receipts = match cached {
            Some(receipts) => receipts,
            None => Arc::new(
                self.0
                    .provider()
                    .receipts_by_block(header.hash.into())
                    .map_err(provider_error)?
                    .ok_or_else(|| Into::<ErrorObjectOwned>::into(EthFilterError::ReceiptsUnavailable(header.number)))?,
            ),
        };
        self.render(sealed, &receipts, block, filter)
    }

    /// reth's `blockHash` path (`EthFilter::logs_for_filter`), without its
    /// header-bloom gate.
    fn logs_at_hash(&self, hash: B256, filter: &Filter) -> Result<Vec<Value>, ErrorObjectOwned> {
        let provider = self.0.provider();
        let Some((receipts, block)) =
            wait(self.0.cache().get_receipts_and_maybe_block(hash)).map_err(provider_error)?
        else {
            // The block may still exist with its receipts pruned.
            return Err(match provider.block_number(hash).map_err(provider_error)? {
                Some(number) => {
                    self.check_available(number)?;
                    EthFilterError::ReceiptsUnavailable(number).into()
                }
                None => self.header_not_found(hash),
            });
        };
        let header: Header<Eth> = match &block {
            Some(block) => block.clone_sealed_header(),
            None => SealedHeader::new(
                provider
                    .header_by_hash_or_number(hash.into())
                    .map_err(provider_error)?
                    .ok_or_else(|| self.header_not_found(hash))?,
                hash,
            ),
        };
        self.check_available(header.number())?;
        self.render(&header, &receipts, block, filter)
    }
}

#[cfg(test)]
#[path = "deferred_logs_reth_tests.rs"]
mod tests;
