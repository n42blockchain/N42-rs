// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! A block that asks for a block hash this node does not know.
//!
//! `BLOCKHASH` names any of the 256 blocks below the executing one. All of
//! them exist, so an unknown one is a gap in this node's own records and the
//! execution fails without a verdict on the block
//! (`EvmStateProviderAdapter::block_hash`). The block is then executed again
//! and again and the node stands still until the gap is filled, so the error
//! says which hash is missing and which block needs it, and the log says it
//! once per block.

use alloy_primitives::{BlockNumber, B256};
use evm2::{evm::registry::HandlerError, AnyError, DatabaseError};
use reth_evm::{execute::InternalBlockExecutionError, BlockExecutionError};
use reth_storage_api::UnknownBlockHash;
use reth_storage_errors::provider::ProviderError;
use std::{collections::VecDeque, sync::Mutex};

/// The block `asking` (its number; `parent` is the block below it) needs the
/// hash of the block `asked`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error(
    "block {asking} (on parent {parent}) asks for the hash of block {asked}, which this node does not know; \
     no verdict on the block (transaction {transaction})"
)]
pub struct HashUnknownToBlock {
    /// The executing block's number.
    pub asking: BlockNumber,
    /// The executing block's parent.
    pub parent: B256,
    /// The number whose hash is not known.
    pub asked: BlockNumber,
    /// The transaction that asked.
    pub transaction: B256,
}

/// Blocks remembered as said.
const SAID_KEPT: usize = 64;

/// The blocks said, oldest first: `(asking, parent, asked)`.
static SAID: Mutex<VecDeque<(BlockNumber, B256, BlockNumber)>> = Mutex::new(VecDeque::new());

/// Names the executing block in an error [`UnknownBlockHash`] is the cause of,
/// and logs it the first time unless `quiet`; returns any other error as it is.
pub(crate) fn name(err: BlockExecutionError, asking: BlockNumber, parent: B256, quiet: bool) -> BlockExecutionError {
    let BlockExecutionError::Internal(InternalBlockExecutionError::EVM { hash, error }) = &err else {
        return err;
    };
    let Some(UnknownBlockHash { asked }) = cause(error) else { return err };
    let named = HashUnknownToBlock { asking, parent, asked, transaction: *hash };
    if !quiet && first_time(&named) {
        tracing::error!(
            target: "n42.evm",
            block = asking, %parent, asked, transaction = %named.transaction,
            "the block asks for the hash of a block this node does not know: it cannot be executed here, and is tried again without a verdict"
        );
    }
    BlockExecutionError::other(named)
}

/// The unknown hash behind a transaction's failure, if that is what it is.
fn cause(error: &AnyError) -> Option<UnknownBlockHash> {
    let database: &DatabaseError = match error.downcast_ref::<HandlerError>()? {
        HandlerError::Database(database) => database,
        _ => return None,
    };
    database.downcast_ref::<ProviderError>()?.downcast_other_ref::<UnknownBlockHash>().copied()
}

/// Whether this block's missing hash is said for the first time.
fn first_time(named: &HashUnknownToBlock) -> bool {
    let key = (named.asking, named.parent, named.asked);
    let mut said = SAID.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if said.contains(&key) {
        return false;
    }
    if said.len() >= SAID_KEPT {
        said.pop_front();
    }
    said.push_back(key);
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Said once however often the block is executed again; another block, or
    /// another missing hash of the same block, is said too.
    #[test]
    fn a_missing_hash_is_said_once_per_block() {
        let parent = B256::repeat_byte(0x91);
        let named = HashUnknownToBlock { asking: 303, parent, asked: 299, transaction: B256::ZERO };
        assert!(first_time(&named));
        for _ in 0..200 {
            assert!(!first_time(&HashUnknownToBlock { transaction: B256::repeat_byte(1), ..named }));
        }
        assert!(first_time(&HashUnknownToBlock { asked: 298, ..named }));
        assert!(first_time(&HashUnknownToBlock { asking: 304, ..named }));
        assert!(first_time(&HashUnknownToBlock { parent: B256::repeat_byte(0x92), ..named }));
        assert!(!first_time(&named));
    }

    /// The error names both blocks; another failure is passed on unchanged.
    #[test]
    fn the_error_names_the_block_asked_for_and_the_block_that_asks() {
        let failure = |err: ProviderError| {
            let error = HandlerError::Database(DatabaseError::new(err, true));
            BlockExecutionError::Internal(InternalBlockExecutionError::EVM {
                hash: B256::repeat_byte(5),
                error: AnyError::new(error),
            })
        };
        let parent = B256::repeat_byte(0x93);
        let named = name(failure(ProviderError::other(UnknownBlockHash { asked: 299 })), 303, parent, true);
        assert!(matches!(named, BlockExecutionError::Internal(_)), "no verdict: {named}");
        let text = named.to_string();
        assert!(text.contains("block 303") && text.contains("the hash of block 299"), "{text}");
        let key = HashUnknownToBlock { asking: 303, parent, asked: 299, transaction: B256::ZERO };
        assert!(first_time(&key), "a quiet execution neither logs nor counts as said");
        let other = name(failure(ProviderError::BestBlockNotFound), 303, parent, false).to_string();
        assert_eq!(other, failure(ProviderError::BestBlockNotFound).to_string());
    }
}
