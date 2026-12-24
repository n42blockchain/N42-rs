// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! A block that needs bytecode this node does not hold.
//!
//! An account's code hash without its bytecode is a gap in this node's own
//! records, and the execution fails without a verdict on the block
//! (`EvmStateProviderAdapter::bytecode_by_hash`). The error names the block,
//! the account and the code hash, and the log says it at most once a minute
//! per code hash. A build leaves the transaction out instead of failing
//! (`payload.rs`).

use alloy_primitives::{Address, BlockNumber, B256};
use evm2::{evm::registry::HandlerError, AnyError, DatabaseError};
use reth_evm::{execute::InternalBlockExecutionError, BlockExecutionError};
use reth_storage_api::UnknownCode;
use reth_storage_errors::provider::ProviderError;
use std::{
    collections::VecDeque,
    sync::Mutex,
    time::{Duration, Instant},
};

/// The block `asking` (its number; `parent` is the block below it) needs the
/// bytecode of `code_hash`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CodeUnknownToBlock {
    /// The executing block's number.
    pub asking: BlockNumber,
    /// The executing block's parent.
    pub parent: B256,
    /// An account with this code hash that the block read; `None` when the
    /// execution was past the point where it can be told (a system call at
    /// the block's end).
    pub account: Option<Address>,
    /// The code hash without bytecode.
    pub code_hash: B256,
    /// The transaction that needed it; `None` for a system call.
    pub transaction: Option<B256>,
}

impl std::fmt::Display for CodeUnknownToBlock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "block {} (on parent {}) needs the bytecode of code hash {}", self.asking, self.parent, self.code_hash)?;
        if let Some(account) = self.account {
            write!(f, " of account {account}")?;
        }
        f.write_str(", which this node does not hold; no verdict on the block")?;
        match self.transaction {
            Some(transaction) => write!(f, " (transaction {transaction})"),
            None => f.write_str(" (a system call)"),
        }
    }
}

impl std::error::Error for CodeUnknownToBlock {}

/// How long one code hash is not said again.
const SAY_AGAIN: Duration = Duration::from_secs(60);

/// Code hashes remembered as said.
const SAID_KEPT: usize = 64;

/// The code hashes said within [`SAY_AGAIN`], oldest first.
static SAID: Mutex<VecDeque<(B256, Instant)>> = Mutex::new(VecDeque::new());

/// Names the executing block in an error [`UnknownCode`] is the cause of, with
/// the account `account_of` finds for the code hash, and logs it unless
/// `quiet` or said within the last minute; returns any other error as it is.
pub(crate) fn name(
    err: BlockExecutionError,
    asking: BlockNumber,
    parent: B256,
    account_of: impl FnOnce(B256) -> Option<Address>,
    quiet: bool,
) -> BlockExecutionError {
    let (transaction, error) = match &err {
        BlockExecutionError::Internal(InternalBlockExecutionError::EVM { hash, error }) => (Some(*hash), error),
        BlockExecutionError::Internal(InternalBlockExecutionError::Other(error)) => (None, error),
        BlockExecutionError::Validation(_) => return err,
    };
    let Some(UnknownCode { code_hash }) = cause(error) else { return err };
    let named = CodeUnknownToBlock { asking, parent, account: account_of(code_hash), code_hash, transaction };
    if !quiet && due(code_hash, Instant::now()) {
        tracing::error!(
            target: "n42.evm",
            block = asking, %parent, account = ?named.account, %code_hash, transaction = ?named.transaction,
            "this node does not hold the bytecode of an account the block runs or reads: \
             an import ends without a verdict, a build leaves the transaction out"
        );
    }
    BlockExecutionError::other(named)
}

/// The missing code behind an execution failure, if that is what it is: a
/// transaction's failure carries the handler's error, a system call's the
/// database's.
fn cause(error: &AnyError) -> Option<UnknownCode> {
    let database: &DatabaseError = match error.downcast_ref::<HandlerError>() {
        Some(HandlerError::Database(database)) => database,
        Some(_) => return None,
        None => error.downcast_ref::<DatabaseError>()?,
    };
    database.downcast_ref::<ProviderError>()?.downcast_other_ref::<UnknownCode>().copied()
}

/// Whether `code_hash` is to be said at `now`, which counts as saying it.
fn due(code_hash: B256, now: Instant) -> bool {
    let mut said = SAID.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    said.retain(|(_, at)| now.saturating_duration_since(*at) < SAY_AGAIN);
    if said.iter().any(|(hash, _)| *hash == code_hash) {
        return false;
    }
    if said.len() >= SAID_KEPT {
        said.pop_front();
    }
    said.push_back((code_hash, now));
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_missing_code_is_said_once_a_minute_per_hash() {
        let (one, other) = (B256::repeat_byte(0xa1), B256::repeat_byte(0xa2));
        let start = Instant::now();
        assert!(due(one, start));
        for second in [0, 1, 59] {
            assert!(!due(one, start + Duration::from_secs(second)), "after {second} s");
        }
        assert!(due(other, start + Duration::from_secs(1)), "another hash is said at once");
        assert!(due(one, start + Duration::from_secs(60)));
        assert!(!due(one, start + Duration::from_secs(61)));
    }

    /// From a transaction and from a system call; anything else is passed on.
    #[test]
    fn the_error_names_the_block_the_account_and_the_code_hash() {
        let (parent, code_hash) = (B256::repeat_byte(0x94), B256::repeat_byte(0xa3));
        let (account, transaction) = (Address::repeat_byte(0x17), B256::repeat_byte(5));
        let missing = || DatabaseError::new(ProviderError::other(UnknownCode { code_hash }), true);
        let in_transaction = |database| {
            BlockExecutionError::Internal(InternalBlockExecutionError::EVM {
                hash: transaction,
                error: AnyError::new(HandlerError::Database(database)),
            })
        };
        for (err, transaction) in [(in_transaction(missing()), Some(transaction)), (BlockExecutionError::other(missing()), None)] {
            let named = name(err, 303, parent, |_| Some(account), true);
            let BlockExecutionError::Internal(internal) = &named else { panic!("no verdict: {named}") };
            let found = internal.downcast_other::<CodeUnknownToBlock>().expect("named");
            assert_eq!(*found, CodeUnknownToBlock { asking: 303, parent, account: Some(account), code_hash, transaction });
            let text = named.to_string();
            for part in ["block 303".to_owned(), parent.to_string(), account.to_string(), code_hash.to_string()] {
                assert!(text.contains(&part), "{part}: {text}");
            }
        }
        assert!(due(code_hash, Instant::now()), "a quiet execution neither logs nor counts as said");
        let another = || in_transaction(DatabaseError::new(ProviderError::BestBlockNotFound, true));
        assert_eq!(name(another(), 303, parent, |_| None, false).to_string(), another().to_string());
    }
}
