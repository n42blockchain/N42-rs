// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The pool's side of Profile 1's admission rules
//! (`n42_tx_types::p1_admission`, coordinator ruling n42-b2, rounds 6 and
//! 7): a validator around reth's that refuses, on a Profile-1 chain,
//!
//! - a type-4 transaction whose recovered authority list contains its own
//!   sender (round 6, item 1),
//! - a legacy transaction without a chain id (round 7, item 7),
//! - a transaction whose sender has code in the pool's current state, an
//!   EIP-7702 delegation designator included (round 7, item 8),
//!
//! and the eviction that keeps item 8 true while transactions wait: a
//! sender that gains code in a canonical block loses its pooled
//! transactions on that canonical update ([`evict_on_delegation`]).
//!
//! Every way into reth's pool goes through the validator, so this one
//! wrapper covers `eth_sendRawTransaction`, the validator's forward of the
//! fleet's gossip ([`crate::gossip_admission`]), devp2p gossip, the binary ingest's pool
//! door, the reload of the persisted pool at start-up (reth's
//! `load_and_reinsert_transactions` re-adds every backed-up transaction
//! through `add_transaction`) and the re-injection after a reorg (reth's
//! maintenance task, `add_external_transactions`).
//!
//! The two static refusals are decided before reth's validator runs (no
//! state read); item 8 is decided from reth's own outcome, which carries
//! the sender's code hash from the account read it already does for
//! EIP-3607 (`bytecode_hash`), so it costs no extra read.
//!
//! A refusal is [`InvalidPoolTransactionError::Other`] carrying
//! [`P1AdmissionRefusal`]: reth's RPC maps it to code -32000
//! (`EthRpcErrorCode::InvalidInput`) with the error's own text as the
//! message, and its `is_bad_transaction` is `false`, so the network's
//! transaction manager neither penalises the peer that sent it nor records
//! its hash as a bad import.

use alloy_primitives::{Address, TxHash};
use futures_util::{Stream, StreamExt as _};
use n42_tx_types::p1_admission;
use reth_chain_state::CanonStateNotification;
use reth_execution_types::Chain;
use reth_primitives_traits::{
    transaction::error::InvalidTransactionError, AlloyBlockHeader as _, BlockBody as _, NodePrimitives, SealedBlock,
};
use reth_storage_api::{AccountReader as _, StateProviderBox, StateProviderFactory};
use reth_transaction_pool::{
    error::{InvalidPoolTransactionError, PoolTransactionError},
    PoolTransaction, TransactionOrigin, TransactionPool, TransactionValidationOutcome, TransactionValidator,
};

/// A Profile-1 admission refusal. Its message is one of
/// `n42_tx_types::p1_admission`'s byte-exact strings
/// ([`p1_admission::SELF_SPONSORED_AUTHORIZATION`],
/// [`p1_admission::LEGACY_WITHOUT_CHAIN_ID`],
/// [`p1_admission::SENDER_WITH_CODE`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct P1AdmissionRefusal(pub &'static str);

impl PoolTransactionError for P1AdmissionRefusal {
    /// Not a bad transaction: a peer relaying it broke no rule of its own
    /// chain's gossip (the transaction is well-formed and correctly
    /// signed, and the sender's code is a matter of this node's state), so
    /// no penalty.
    fn is_bad_transaction(&self) -> bool {
        false
    }

    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

/// The pool's static refusal of `tx` from `sender` on a chain whose
/// Profile-1 flag is `profile1` (items 1 and 7), or `None`.
pub fn admission_refusal<T: alloy_consensus::Transaction + ?Sized>(
    profile1: bool,
    tx: &T,
    sender: Address,
) -> Option<InvalidPoolTransactionError> {
    profile1
        .then(|| p1_admission::static_refusal(tx, sender))
        .flatten()
        .map(|message| InvalidPoolTransactionError::other(P1AdmissionRefusal(message)))
}

/// Item 8 on reth's validation outcome: a transaction reth admitted whose
/// sender's code hash (read by reth for EIP-3607) names code, a delegation
/// designator included, is refused; so is one reth refused because its
/// sender has code that is not a delegation (EIP-3607), with the agreed
/// message instead of reth's. Anything else passes as it came.
pub fn sender_code_refusal<T: PoolTransaction>(
    profile1: bool,
    outcome: TransactionValidationOutcome<T>,
) -> TransactionValidationOutcome<T> {
    if !profile1 {
        return outcome;
    }
    let refusal = || InvalidPoolTransactionError::other(P1AdmissionRefusal(p1_admission::SENDER_WITH_CODE));
    match outcome {
        TransactionValidationOutcome::Valid { bytecode_hash, transaction, .. }
            if p1_admission::has_code(bytecode_hash) =>
        {
            TransactionValidationOutcome::Invalid(transaction.into_transaction(), refusal())
        }
        TransactionValidationOutcome::Invalid(
            tx,
            InvalidPoolTransactionError::Consensus(InvalidTransactionError::SignerAccountHasBytecode),
        ) => TransactionValidationOutcome::Invalid(tx, refusal()),
        outcome => outcome,
    }
}

/// reth's validator `V` with Profile 1's admission rules around it: a
/// statically refused transaction never reaches `V` (no state read), the
/// rest go to it as they came, a batch as a batch, and `V`'s outcomes pass
/// through [`sender_code_refusal`].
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
        // On any chain: a 0x05 transaction before the next block may carry it.
        if alloy_consensus::Typed2718::ty(tx) == n42_tx_types::FALCON_TX_TYPE_ID && !n42_tx_types::pq_tx_admitted() {
            return Some(InvalidPoolTransactionError::Consensus(InvalidTransactionError::TxTypeNotSupported));
        }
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
        let profile1 = self.profile1;
        let checked = |outcomes: Vec<TransactionValidationOutcome<V::Transaction>>| {
            outcomes.into_iter().map(move |outcome| sender_code_refusal(profile1, outcome))
        };
        if passed.len() == refused.len() {
            return checked(inner(passed).await).collect();
        }
        let mut validated = checked(if passed.is_empty() { Vec::new() } else { inner(passed).await });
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
            None => sender_code_refusal(self.profile1, self.inner.validate_transaction(origin, transaction).await),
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
        n42_tx_types::set_pq_tx_head(new_tip_block.number());
        self.inner.on_new_head_block(new_tip_block);
    }
}

/// The authorities a committed chain's type-4 transactions name, each once,
/// in the order they first appear: every tuple that recovers under
/// EIP-7702's bounds ([`p1_admission::recovers`]), whether execution
/// applied it or not (that is what [`evict_delegated_senders`] checks
/// against state). Read from the blocks, so it works on a notification
/// built without its execution outcome (`N42_CANON_NOTIFY_LEAN=1`).
pub fn delegation_authorities<N: NodePrimitives>(chain: &Chain<N>) -> Vec<Address> {
    let mut seen = std::collections::HashSet::new();
    chain
        .blocks_iter()
        .flat_map(|block| block.body().transactions_iter())
        .filter_map(alloy_consensus::Transaction::authorization_list)
        .flatten()
        .filter_map(p1_admission::recovers)
        .filter(|authority| seen.insert(*authority))
        .collect()
}

/// Item 8's eviction for one committed chain: every authority of
/// [`delegation_authorities`] that has transactions in `pool` and has code
/// now loses them all (`remove_transactions_by_sender`, as a discard). Code
/// is read from the chain's execution outcome when the outcome holds the
/// account, else from `code` (the node's latest state; reached only for an
/// authority with pooled transactions, so at most once per such authority).
/// A read that fails evicts: a transaction kept against unknown state may
/// never be includable, while an evicted one can be sent again and is then
/// judged by the pool. Returns the evicted hashes.
pub fn evict_delegated_senders<N: NodePrimitives, P, E>(
    pool: &P,
    chain: &Chain<N>,
    mut code: impl FnMut(Address) -> Result<bool, E>,
) -> Vec<TxHash>
where
    P: TransactionPool,
    E: std::fmt::Display,
{
    let bundle = &chain.execution_outcome().bundle;
    let mut evicted = Vec::new();
    for authority in delegation_authorities(chain) {
        if pool.get_transactions_by_sender(authority).is_empty() {
            continue;
        }
        let coded = match bundle.account(&authority) {
            Some(account) => account.info.as_ref().is_some_and(|info| p1_admission::has_code(Some(info.code_hash))),
            None => code(authority).unwrap_or_else(|err| {
                tracing::warn!(target: "txpool", %authority, %err, "profile 1: cannot read an authority's code; evicting its transactions");
                true
            }),
        };
        if coded {
            let removed = pool.remove_transactions_by_sender(authority);
            tracing::debug!(target: "txpool", %authority, evicted = removed.len(), "{}", p1_admission::SENDER_WITH_CODE);
            evicted.extend(removed.iter().map(|tx| *tx.hash()));
        }
    }
    evicted
}

/// `events`, the canonical-state stream the pool's maintenance task reads,
/// with item 8's eviction run on each notification's committed chain just
/// before the maintenance task sees it: on a Profile-1 chain a sender whose
/// delegation landed loses its pooled transactions at the latest on the
/// pool's canonical-state update for that block. Code is read from the
/// notification's outcome, else from `state`'s latest state (opened once per
/// notification, only when needed). Off Profile 1 the stream is untouched.
pub fn evict_on_delegation<N: NodePrimitives, St, P, S>(
    events: St,
    pool: P,
    state: S,
    profile1: bool,
) -> impl Stream<Item = CanonStateNotification<N>> + Send + Unpin
where
    St: Stream<Item = CanonStateNotification<N>> + Send + Unpin,
    P: TransactionPool + 'static,
    S: StateProviderFactory + Send + 'static,
{
    events.inspect(move |notification| {
        if !profile1 {
            return;
        }
        let mut latest: Option<StateProviderBox> = None;
        evict_delegated_senders(&pool, &notification.committed(), |authority| {
            let provider = match &mut latest {
                Some(provider) => provider,
                slot @ None => slot.insert(state.latest()?),
            };
            Ok::<_, reth_storage_api::errors::ProviderError>(p1_admission::has_code(
                provider.basic_account(&authority)?.and_then(|account| account.bytecode_hash),
            ))
        });
    })
}

#[cfg(test)]
#[path = "p1_admission_tests.rs"]
pub(crate) mod tests;
