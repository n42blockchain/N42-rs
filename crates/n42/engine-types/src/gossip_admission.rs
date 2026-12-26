// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The pool's door for transactions the validator heard on the fleet's
//! gossip (`n42Engine_addGossipedTransactions`).
//!
//! They enter with [`TransactionOrigin::External`], as another node's
//! transactions do. A transaction a user submits at this node's own RPC
//! keeps [`TransactionOrigin::Local`]. What the pool does differently for an
//! external one:
//!
//! - the RPC's fee cap (`--rpc.txfeecap`) does not apply: it protects a user
//!   of this node from a mistake, and says nothing about a transaction the
//!   fleet already carries;
//! - `--txpool.max-account-slots` applies;
//! - a full pool drops external transactions before local ones;
//! - one that waits behind a nonce gap longer than `--txpool.lifetime` is
//!   dropped;
//! - on a Profile 1 chain it is saved in a file of its own over a restart
//!   ([`crate::gossip_backup`]), and elsewhere not.
//!
//! Each refused transaction gives one debug line and one count under its
//! reason ([`METRIC_GOSSIP_REFUSED_TOTAL`]). One the pool already holds is
//! no refusal: gossip brings most transactions more than once.

use alloy_primitives::{keccak256, Address, Bytes, TxHash};
use reth_primitives_traits::transaction::error::InvalidTransactionError;
use reth_rpc_eth_types::{utils::recover_raw_transaction, EthApiError};
use reth_transaction_pool::{
    error::{InvalidPoolTransactionError, PoolErrorKind},
    PoolPooledTx, PoolTransaction, TransactionOrigin, TransactionPool,
};

/// Gossiped transactions the pool refused, by `reason` ([`refusal_reason`]).
pub const METRIC_GOSSIP_REFUSED_TOTAL: &str = "n42_txpool_gossip_refused_total";

/// The most transactions one call takes.
pub const MAX_GOSSIP_BATCH: usize = 10_000;

/// The refusal's label, one of a fixed set.
pub const fn refusal_reason(kind: &PoolErrorKind) -> &'static str {
    match kind {
        PoolErrorKind::AlreadyImported => "already_known",
        PoolErrorKind::ReplacementUnderpriced => "replacement_underpriced",
        PoolErrorKind::FeeCapBelowMinimumProtocolFeeCap(_) => "fee_below_minimum",
        PoolErrorKind::SpammerExceededCapacity(_) => "sender_slots",
        PoolErrorKind::DiscardedOnInsert => "pool_full",
        PoolErrorKind::ExistingConflictingTransactionType(..) => "type_conflict",
        PoolErrorKind::Other(_) => "internal",
        PoolErrorKind::InvalidTransaction(invalid) => match invalid {
            InvalidPoolTransactionError::Consensus(InvalidTransactionError::NonceNotConsistent { .. }) => {
                "nonce_too_low"
            }
            InvalidPoolTransactionError::Consensus(InvalidTransactionError::InsufficientFunds(_))
            | InvalidPoolTransactionError::Overdraft { .. } => "insufficient_funds",
            InvalidPoolTransactionError::ExceedsFeeCap { .. } => "fee_cap",
            InvalidPoolTransactionError::ExceedsGasLimit(..)
            | InvalidPoolTransactionError::MaxTxGasLimitExceeded(..) => "gas_limit",
            InvalidPoolTransactionError::OversizedData { .. }
            | InvalidPoolTransactionError::ExceedsMaxInitCodeSize(..) => "oversized",
            InvalidPoolTransactionError::Underpriced
            | InvalidPoolTransactionError::PriorityFeeBelowMinimum { .. } => "underpriced",
            _ => "invalid",
        },
    }
}

/// One refusal's count and debug line. `sender` is absent when it could not
/// be recovered.
fn note_refused(reason: &'static str, hash: TxHash, sender: Option<Address>, err: &dyn std::fmt::Display) {
    metrics::counter!(METRIC_GOSSIP_REFUSED_TOTAL, "reason" => reason).increment(1);
    tracing::debug!(target: "txpool", %hash, ?sender, reason, %err, "gossiped transaction refused");
}

/// Adds `raw` (EIP-2718 bytes) to `pool` as external transactions, in one
/// batch and in the order given. Answers one element per transaction, in that
/// order: `None` for one the pool took, else the text
/// `eth_sendRawTransaction` would have refused it with.
pub async fn add_gossiped<P>(pool: &P, raw: Vec<Bytes>) -> Vec<Option<String>>
where
    P: TransactionPool,
{
    let count = raw.len();
    // Signature recovery is CPU work: off the RPC's async workers.
    let recovered = tokio::task::spawn_blocking(move || {
        raw.into_iter()
            .map(|raw| {
                recover_raw_transaction::<PoolPooledTx<P>>(&raw)
                    .map(P::Transaction::from_pooled)
                    .map_err(|err| (keccak256(&raw), err.to_string()))
            })
            .collect::<Vec<_>>()
    })
    .await;
    let recovered = match recovered {
        Ok(recovered) => recovered,
        // The task failed or the runtime is shutting down; nothing was added.
        Err(err) => {
            tracing::warn!(target: "txpool", count, %err, "gossiped transactions not added");
            return vec![Some("internal error".to_owned()); count];
        }
    };

    let mut answers = Vec::with_capacity(recovered.len());
    let mut places = Vec::with_capacity(recovered.len());
    let mut transactions = Vec::with_capacity(recovered.len());
    for (place, transaction) in recovered.into_iter().enumerate() {
        match transaction {
            Ok(transaction) => {
                answers.push(None);
                places.push((place, transaction.sender()));
                transactions.push(transaction);
            }
            Err((hash, err)) => {
                note_refused("malformed", hash, None, &err);
                answers.push(Some(err));
            }
        }
    }
    if transactions.is_empty() {
        return answers;
    }
    let results = pool.add_transactions(TransactionOrigin::External, transactions).await;
    for ((place, sender), result) in places.into_iter().zip(results) {
        let Err(err) = result else { continue };
        if !matches!(err.kind, PoolErrorKind::AlreadyImported) {
            note_refused(refusal_reason(&err.kind), err.hash, Some(sender), &err.kind);
        }
        answers[place] = Some(EthApiError::from(err).to_string());
    }
    answers
}

#[cfg(test)]
#[path = "gossip_admission_tests.rs"]
pub(crate) mod tests;
