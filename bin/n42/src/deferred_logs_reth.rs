// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! [`LogSource`] over reth's eth API: its provider, its RPC converter and its
//! canonical-state notifications. Logs are matched and rendered exactly as
//! reth's filter does (`logs_utils::append_matching_block_logs`, which has no
//! bloom gate) and as its `log_stream` does, minus the header-bloom gate.

use super::{CanonUpdate, LogSource};
use alloy_consensus::{transaction::TxHashRef, BlockHeader, TxReceipt};
use alloy_primitives::{Bloom, B256};
use alloy_rpc_types::{BlockNumberOrTag, Filter, Log};
use futures::{stream::BoxStream, StreamExt};
use jsonrpsee::types::ErrorObjectOwned;
use reth_primitives_traits::SealedHeader;
use reth_provider::{
    BlockIdReader, BlockNumReader, CanonStateNotification, CanonStateSubscriptions, HeaderProvider,
    ProviderError, ReceiptProvider,
};
use reth_rpc::eth::filter::EthFilterError;
use reth_rpc_convert::RpcConvert;
use reth_rpc_eth_api::{EthApiTypes, RpcNodeCore};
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

/// [`LogSource`] over reth's eth API `Eth`.
#[derive(Debug, Clone)]
pub struct RethLogSource<Eth>(pub Eth);

impl<Eth> LogSource for RethLogSource<Eth>
where
    Eth: RpcNodeCore + EthApiTypes<RpcConvert: RpcConvert<Primitives = Eth::Primitives>>,
{
    fn best_number(&self) -> Result<u64, ErrorObjectOwned> {
        self.0.provider().best_block_number().map_err(provider_error)
    }

    fn resolve(&self, tag: BlockNumberOrTag) -> Result<Option<u64>, ErrorObjectOwned> {
        self.0.provider().convert_block_number(tag).map_err(provider_error)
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

    fn headers(&self, from: u64, to: u64) -> Result<Vec<(u64, B256, Bloom)>, ErrorObjectOwned> {
        let headers = self.0.provider().sealed_headers_range(from..=to).map_err(provider_error)?;
        Ok(headers.iter().map(|h| (h.number(), h.hash(), h.logs_bloom())).collect())
    }

    fn block_logs(&self, hash: B256, filter: &Filter) -> Result<Vec<Value>, ErrorObjectOwned> {
        let provider = self.0.provider();
        let Some(receipts) = provider.receipts_by_block(hash.into()).map_err(provider_error)? else {
            // reth's blockHash path: the block may exist with its receipts pruned.
            return Err(match provider.block_number(hash).map_err(provider_error)? {
                Some(number) => {
                    self.check_available(number)?;
                    EthFilterError::ReceiptsUnavailable(number).into()
                }
                None => provider_error(ProviderError::HeaderNotFound(hash.into())),
            });
        };
        let header = provider
            .header(hash)
            .map_err(provider_error)?
            .ok_or_else(|| provider_error(ProviderError::HeaderNotFound(hash.into())))?;
        let header = SealedHeader::new(header, hash);
        let mut logs = Vec::new();
        append_matching_block_logs(
            &mut logs,
            self.0.converter(),
            ProviderOrBlock::Provider(provider),
            filter,
            &header,
            &receipts,
            false,
        )
        .map_err(Into::<ErrorObjectOwned>::into)?;
        to_values(logs)
    }

    fn canon_updates(&self) -> BoxStream<'static, Arc<dyn CanonUpdate>> {
        let eth = self.0.clone();
        self.0
            .provider()
            .canonical_state_stream()
            .map(move |notification| {
                Arc::new(RethCanonUpdate { eth: eth.clone(), notification }) as Arc<dyn CanonUpdate>
            })
            .boxed()
    }
}

struct RethCanonUpdate<Eth: RpcNodeCore> {
    eth: Eth,
    notification: CanonStateNotification<Eth::Primitives>,
}

impl<Eth> CanonUpdate for RethCanonUpdate<Eth>
where
    Eth: RpcNodeCore + EthApiTypes<RpcConvert: RpcConvert<Primitives = Eth::Primitives>>,
{
    /// reth's `EthSubscriptions::log_stream` for one notification, without
    /// `matching_block_logs_with_tx_hashes`'s header-bloom gate.
    fn matching_logs(&self, filter: &Filter) -> Vec<Value> {
        let converter = self.eth.converter();
        let reverted = self.notification.reverted();
        let committed = self.notification.committed();
        let reverted = reverted
            .iter()
            .flat_map(|chain| chain.blocks_and_receipts().map(|(block, receipts)| (block, receipts, true)));
        let committed = committed.blocks_and_receipts().map(|(block, receipts)| (block, receipts, false));
        let mut out = Vec::new();
        for (block, receipts, removed) in reverted.chain(committed) {
            let header = block.sealed_header();
            let num_hash = header.num_hash();
            if !filter.matches_block(&num_hash) {
                continue;
            }
            let mut log_index = 0u64;
            for (index, (tx, receipt)) in block.transactions_recovered().zip(receipts.iter()).enumerate() {
                for log in receipt.logs() {
                    if filter.matches(log) {
                        let rpc = Log {
                            inner: log.clone(),
                            block_hash: Some(num_hash.hash),
                            block_number: Some(num_hash.number),
                            transaction_hash: Some(*tx.tx_hash()),
                            transaction_index: Some(index as u64),
                            log_index: Some(log_index),
                            removed,
                            block_timestamp: Some(header.timestamp()),
                        };
                        match converter.convert_log(rpc, receipt, header).map(serde_json::to_value) {
                            Ok(Ok(value)) => out.push(value),
                            Ok(Err(err)) => tracing::error!(target: "rpc", %err, "failed to render a log"),
                            Err(err) => {
                                let err: ErrorObjectOwned = err.into();
                                tracing::error!(target: "rpc", %err, "failed to convert a log");
                            }
                        }
                    }
                    log_index += 1;
                }
            }
        }
        out
    }
}
