// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The pool's side of Profile 1's self-sponsored EIP-7702 rule
//! (`n42_tx_types::p1_admission`, coordinator ruling n42-b2): a validator
//! around reth's that refuses, on a Profile-1 chain, a type-4 transaction
//! whose recovered authority list contains its own sender.
//!
//! Every way into reth's pool goes through the validator, so this one
//! wrapper covers `eth_sendRawTransaction` (local RPC and the validator's
//! forward of the fleet's gossip), devp2p gossip, the binary ingest's pool
//! door, the reload of the persisted pool at start-up (reth's
//! `load_and_reinsert_transactions` re-adds every backed-up transaction
//! through `add_transaction`) and the re-injection after a reorg (reth's
//! maintenance task, `add_external_transactions`).
//!
//! The refusal is [`InvalidPoolTransactionError::Other`] carrying
//! [`SelfSponsoredAuthorization`]: reth's RPC maps it to code -32000
//! (`EthRpcErrorCode::InvalidInput`) with the error's own text as the
//! message, and its `is_bad_transaction` is `false`, so the network's
//! transaction manager neither penalises the peer that sent it nor records
//! its hash as a bad import.

use alloy_primitives::Address;
use reth_primitives_traits::SealedBlock;
use reth_transaction_pool::{
    error::{InvalidPoolTransactionError, PoolTransactionError},
    PoolTransaction, TransactionOrigin, TransactionValidationOutcome, TransactionValidator,
};

/// The refusal of a self-sponsored authorization on Profile 1. Its message
/// is [`n42_tx_types::p1_admission::SELF_SPONSORED_AUTHORIZATION`],
/// byte-exact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("{}", n42_tx_types::p1_admission::SELF_SPONSORED_AUTHORIZATION)]
pub struct SelfSponsoredAuthorization;

impl PoolTransactionError for SelfSponsoredAuthorization {
    /// Not a bad transaction: a peer relaying it broke no rule of its own
    /// chain's gossip (the transaction is well-formed and correctly
    /// signed), so no penalty.
    fn is_bad_transaction(&self) -> bool {
        false
    }

    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

/// The pool's refusal of `tx` from `sender` on a chain whose Profile-1 flag
/// is `profile1`, or `None`.
pub fn admission_refusal<T: alloy_consensus::Transaction + ?Sized>(
    profile1: bool,
    tx: &T,
    sender: Address,
) -> Option<InvalidPoolTransactionError> {
    (profile1 && n42_tx_types::p1_admission::self_sponsored(tx, sender))
        .then(|| InvalidPoolTransactionError::other(SelfSponsoredAuthorization))
}

/// reth's validator `V` with Profile 1's self-sponsored rule in front: a
/// refused transaction never reaches `V` (no state read), the rest go to it
/// as they came, a batch as a batch.
#[derive(Debug, Clone)]
pub struct P1AdmissionValidator<V> {
    inner: V,
    profile1: bool,
}

impl<V> P1AdmissionValidator<V> {
    /// `inner`, with the rule applied when `profile1`.
    pub const fn new(inner: V, profile1: bool) -> Self {
        Self { inner, profile1 }
    }

    /// The validator underneath.
    pub const fn inner(&self) -> &V {
        &self.inner
    }

    fn refusal(&self, tx: &V::Transaction) -> Option<InvalidPoolTransactionError>
    where
        V: TransactionValidator,
    {
        admission_refusal(self.profile1, tx, tx.sender())
    }

    /// Splits a batch into its refused outcomes (by position) and the rest,
    /// which go to `inner` in order; then merges the two back in the
    /// batch's order.
    async fn validate_batch<I>(
        &self,
        transactions: impl IntoIterator<Item = (TransactionOrigin, V::Transaction)>,
        inner: impl FnOnce(Vec<(TransactionOrigin, V::Transaction)>) -> I,
    ) -> Vec<TransactionValidationOutcome<V::Transaction>>
    where
        V: TransactionValidator,
        I: std::future::Future<Output = Vec<TransactionValidationOutcome<V::Transaction>>>,
    {
        let mut refused: Vec<Option<TransactionValidationOutcome<V::Transaction>>> = Vec::new();
        let mut passed = Vec::new();
        for (origin, tx) in transactions {
            match self.refusal(&tx) {
                Some(err) => refused.push(Some(TransactionValidationOutcome::Invalid(tx, err))),
                None => {
                    refused.push(None);
                    passed.push((origin, tx));
                }
            }
        }
        if passed.len() == refused.len() {
            return inner(passed).await;
        }
        let mut validated = if passed.is_empty() { Vec::new() } else { inner(passed).await }.into_iter();
        refused.into_iter().filter_map(|outcome| outcome.or_else(|| validated.next())).collect()
    }
}

impl<V> TransactionValidator for P1AdmissionValidator<V>
where
    V: TransactionValidator,
    V::Transaction: alloy_consensus::Transaction,
{
    type Transaction = V::Transaction;
    type Block = V::Block;

    async fn validate_transaction(
        &self,
        origin: TransactionOrigin,
        transaction: Self::Transaction,
    ) -> TransactionValidationOutcome<Self::Transaction> {
        match self.refusal(&transaction) {
            Some(err) => TransactionValidationOutcome::Invalid(transaction, err),
            None => self.inner.validate_transaction(origin, transaction).await,
        }
    }

    async fn validate_transactions(
        &self,
        transactions: impl IntoIterator<Item = (TransactionOrigin, Self::Transaction), IntoIter: Send> + Send,
    ) -> Vec<TransactionValidationOutcome<Self::Transaction>> {
        self.validate_batch(transactions, |passed| self.inner.validate_transactions(passed)).await
    }

    async fn validate_transactions_with_origin(
        &self,
        origin: TransactionOrigin,
        transactions: impl IntoIterator<Item = Self::Transaction, IntoIter: Send> + Send,
    ) -> Vec<TransactionValidationOutcome<Self::Transaction>> {
        self.validate_batch(transactions.into_iter().map(|tx| (origin, tx)), |passed| {
            self.inner.validate_transactions_with_origin(origin, passed.into_iter().map(|(_, tx)| tx))
        })
        .await
    }

    fn on_new_head_block(&self, new_tip_block: &SealedBlock<Self::Block>) {
        self.inner.on_new_head_block(new_tip_block);
    }
}

#[cfg(test)]
#[path = "p1_admission_tests.rs"]
pub(crate) mod tests;
