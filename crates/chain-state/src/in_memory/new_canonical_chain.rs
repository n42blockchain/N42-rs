use super::ExecutedBlock;
use crate::CanonStateNotification;
use alloy_primitives::{BlockNumber, B256};
use reth_ethereum_primitives::EthPrimitives;
use reth_execution_types::{Chain, ExecutionOutcome};
use reth_primitives_traits::{NodePrimitives, RecoveredBlock, SignedTransaction};
use std::sync::Arc;

/// Non-empty chain of blocks.
#[derive(Debug)]
pub enum NewCanonicalChain<N: NodePrimitives = EthPrimitives> {
    /// A simple append to the current canonical head
    Commit {
        /// all blocks that lead back to the canonical head
        new: Vec<ExecutedBlock<N>>,
    },
    /// A reorged chain consists of two chains that trace back to a shared ancestor block at which
    /// point they diverge.
    Reorg {
        /// All blocks of the _new_ chain
        new: Vec<ExecutedBlock<N>>,
        /// All blocks of the _old_ chain
        old: Vec<ExecutedBlock<N>>,
    },
}

/// N42: whether canonical-state notifications are built without execution outcomes.
///
/// Read once from `N42_CANON_NOTIFY_LEAN` (`1` turns it on; default off). Measured in loop351
/// stage k (E=1, seven validator keys on one execution layer, 200k-transfer blocks): the engine
/// tree thread spent 59% of its time in `on_canonical_chain_update`, nearly all of it in
/// [`NewCanonicalChain::to_chain_notification`] deep-cloning each block's execution outcome (the
/// receipts of 200k transactions and the bundle state of ~190k accounts) and extending it block by
/// block: 23 ms per block canonicalised, and the leader's build waited on its anchor.
///
/// Only correct when no subscriber of the canonical-state stream reads
/// `Chain::execution_outcome()` (receipts, bundle, changed accounts): with the switch on the
/// notification's outcome is empty with the right `first_block`, while blocks, trie data and BALs
/// are carried as before. Readers that lose something with the switch on: the transaction-pool
/// maintenance task gets no changed accounts (mined transactions are still removed; a sender's
/// tracked nonce/balance refreshes only when a new transaction of it is validated, or on drift),
/// the payload job generator's pre-cached reads stay empty, the RPC block/receipt and fee-history
/// caches get no entries (reads fall back to the provider), and the `logs` / receipt pubsub
/// streams emit nothing. Blocks, headers and transactions (`newHeads`, the N42 queue pruner, the
/// head followers) are unaffected. Bench-only.
pub fn n42_canon_notify_lean() -> bool {
    static LEAN: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *LEAN.get_or_init(|| std::env::var("N42_CANON_NOTIFY_LEAN").is_ok_and(|v| v == "1"))
}

/// N42: a copy of `output` for a notification, with its complete revert set when it was handed
/// out before that was merged (`N42_ANSWER_BEFORE_REVERTS`, `n42_deferred_reverts`), waiting for
/// it. A failed fill must stop notification construction: a partial revert
/// set would give subscribers incorrect historical state on a reorg. An output
/// handed out with a thin bundle (`N42_MERGE_ELIDE`, refused from here on: a
/// notification that carries the outcome reads the whole map) gets its shards'
/// accounts put in.
///
/// The failure is fail-stop, deliberately and explicitly: the notification has no error path
/// (`to_chain_notification` is upstream's signature), and leaving the block out of it would give
/// subscribers a gap. The panic names the block, so the operator knows which fill failed.
fn n42_completed_outcome<R: Clone>(
    output: &reth_execution_types::BlockExecutionOutput<R>,
    block: (BlockNumber, B256),
) -> reth_execution_types::BlockExecutionOutput<R> {
    let mut copy = output.clone();
    if let Some(whole) =
        n42_sharded_output::materialized(output, &output.state, "a canonical notification carries the outcome")
    {
        copy.state = whole;
    }
    if let Err(unfilled) = n42_deferred_reverts::complete_in_place(output, &mut copy.state) {
        let (number, hash) = block;
        panic!(
            "N42: the canonical notification for block {number} ({hash}) needs the block's \
             complete revert set, but its deferred revert set was never filled ({unfilled}); \
             stopping rather than publishing a partial one"
        );
    }
    copy
}

#[cfg(test)]
mod completed_outcome_tests {
    use super::n42_completed_outcome;
    use alloy_primitives::B256;
    use reth_execution_types::BlockExecutionOutput;
    use std::sync::Arc;

    #[test]
    fn failed_late_reverts_cannot_be_published_as_a_complete_outcome() {
        let output = Arc::new(BlockExecutionOutput::<u8> {
            state: Default::default(),
            result: Default::default(),
        });
        drop(n42_deferred_reverts::register(&output));
        let panic = std::panic::catch_unwind(|| n42_completed_outcome(&*output, (7, B256::repeat_byte(7))))
            .expect_err("an unfilled revert set stops the notification");
        let message = panic.downcast_ref::<String>().cloned().unwrap_or_default();
        assert!(message.contains("block 7"), "{message}");
        assert!(message.contains(&B256::repeat_byte(7).to_string()), "{message}");
        assert!(message.contains("never filled"), "{message}");
    }

    #[test]
    fn complete_and_filled_outcomes_are_preserved() {
        let output = Arc::new(BlockExecutionOutput::<u8> {
            state: Default::default(),
            result: Default::default(),
        });
        assert_eq!(n42_completed_outcome(&*output, (1, B256::ZERO)).state, output.state);
        let mut reverts = n42_deferred_reverts::Reverts::default();
        reverts.push(Vec::new());
        n42_deferred_reverts::register(&output).fill(reverts.clone(), 7);
        let completed = n42_completed_outcome(&*output, (1, B256::ZERO));
        assert_eq!(completed.state.reverts, reverts);
        assert_eq!(completed.state.reverts_size, 7);
        assert!(output.state.reverts.is_empty());
    }
}

impl<N: NodePrimitives<SignedTx: SignedTransaction>> NewCanonicalChain<N> {
    /// Returns the length of the new chain.
    pub const fn new_block_count(&self) -> usize {
        match self {
            Self::Commit { new } | Self::Reorg { new, .. } => new.len(),
        }
    }

    /// Returns the length of the reorged chain.
    pub const fn reorged_block_count(&self) -> usize {
        match self {
            Self::Commit { .. } => 0,
            Self::Reorg { old, .. } => old.len(),
        }
    }

    /// Converts the new chain into a notification that will be emitted to listeners
    pub fn to_chain_notification(&self) -> CanonStateNotification<N> {
        match self {
            Self::Commit { new } => {
                CanonStateNotification::Commit { new: Arc::new(Self::blocks_to_chain(new)) }
            }
            Self::Reorg { new, old } => CanonStateNotification::Reorg {
                new: Arc::new(Self::blocks_to_chain(new)),
                old: Arc::new(Self::blocks_to_chain(old)),
            },
        }
    }

    /// Converts a slice of executed blocks into a [`Chain`].
    ///
    /// With `N42_CANON_NOTIFY_LEAN=1` (see [`n42_canon_notify_lean`]) the chain carries the
    /// blocks, their trie data handles and BALs but an empty [`ExecutionOutcome`] (no bundle, no
    /// receipts) whose `first_block` is the first block's number.
    fn blocks_to_chain(blocks: &[ExecutedBlock<N>]) -> Chain<N> {
        Self::blocks_to_chain_with(blocks, n42_canon_notify_lean())
    }

    /// [`Self::blocks_to_chain`] with the lean switch passed explicitly.
    fn blocks_to_chain_with(blocks: &[ExecutedBlock<N>], lean: bool) -> Chain<N> {
        let mut chain = match blocks {
            [] => Chain::default(),
            [first, ..] if lean => Chain::new(
                blocks.iter().map(|exec| Arc::clone(&exec.recovered_block)),
                ExecutionOutcome { first_block: first.block_number(), ..Default::default() },
                blocks.iter().map(|exec| (exec.block_number(), exec.trie_data_handle())).collect(),
            ),
            [first, rest @ ..] => {
                let mut chain = Chain::from_block(
                    Arc::clone(&first.recovered_block),
                    ExecutionOutcome::from((
                        n42_completed_outcome(
                            first.execution_outcome(),
                            (first.block_number(), first.recovered_block.hash()),
                        ),
                        first.block_number(),
                    )),
                    first.trie_data_handle(),
                );
                for exec in rest {
                    chain.append_block(
                        Arc::clone(&exec.recovered_block),
                        ExecutionOutcome::from((
                            n42_completed_outcome(
                                exec.execution_outcome(),
                                (exec.block_number(), exec.recovered_block.hash()),
                            ),
                            exec.block_number(),
                        )),
                        exec.trie_data_handle(),
                    );
                }
                chain
            }
        };
        for exec in blocks {
            if let Some(bal) = exec.bal() {
                chain.insert_bal(exec.block_number(), Arc::clone(bal));
            }
        }
        chain
    }

    /// Returns the new tip of the chain.
    ///
    /// Returns the new tip for [`Self::Reorg`] and [`Self::Commit`] variants which commit at least
    /// 1 new block.
    pub fn tip(&self) -> &RecoveredBlock<N::Block> {
        self.new_blocks().last().expect("non empty blocks").recovered_block()
    }

    /// Returns the blocks added to the canonical chain by this update.
    pub fn new_blocks(&self) -> &[ExecutedBlock<N>] {
        match self {
            Self::Commit { new } | Self::Reorg { new, .. } => new,
        }
    }

    /// Returns whether the newly canonicalized blocks contain the given hash.
    ///
    /// This does not include the unchanged canonical prefix before the first new block.
    pub fn contains(&self, hash: B256) -> bool {
        self.new_blocks().iter().any(|block| block.recovered_block().hash() == hash)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_utils::TestBlockBuilder;
    use alloy_eips::eip7685::Requests;
    use alloy_primitives::Bytes;
    use reth_execution_types::DecodedEvmBal;
    use reth_trie::LazyTrieData;
    use std::collections::BTreeMap;

    #[test]
    fn test_to_chain_notification() {
        // Generate 4 blocks
        let mut test_block_builder: TestBlockBuilder = TestBlockBuilder::default();
        let block0 = test_block_builder.get_executed_block_with_number(0, B256::random());
        let block1 =
            test_block_builder.get_executed_block_with_number(1, block0.recovered_block.hash());
        let block1a =
            test_block_builder.get_executed_block_with_number(1, block0.recovered_block.hash());
        let block2 =
            test_block_builder.get_executed_block_with_number(2, block1.recovered_block.hash());
        let block2a =
            test_block_builder.get_executed_block_with_number(2, block1.recovered_block.hash());

        // Test commit notification
        let chain_commit = NewCanonicalChain::Commit { new: vec![block0.clone(), block1.clone()] };

        // Build expected trie data map
        let mut expected_trie_data = BTreeMap::new();
        expected_trie_data.insert(0, LazyTrieData::ready(block0.trie_data()));
        expected_trie_data.insert(1, LazyTrieData::ready(block1.trie_data()));

        // Build expected execution outcome (first_block matches first block number)
        let commit_execution_outcome = ExecutionOutcome {
            receipts: vec![vec![], vec![]],
            requests: vec![Requests::default(), Requests::default()],
            first_block: 0,
            ..Default::default()
        };

        assert_eq!(
            chain_commit.to_chain_notification(),
            CanonStateNotification::Commit {
                new: Arc::new(Chain::new(
                    vec![block0.recovered_block().clone(), block1.recovered_block().clone()],
                    commit_execution_outcome,
                    expected_trie_data,
                ))
            }
        );

        // Test reorg notification
        let chain_reorg = NewCanonicalChain::Reorg {
            new: vec![block1a.clone(), block2a.clone()],
            old: vec![block1.clone(), block2.clone()],
        };

        // Build expected trie data for old chain
        let mut old_trie_data = BTreeMap::new();
        old_trie_data.insert(1, LazyTrieData::ready(block1.trie_data()));
        old_trie_data.insert(2, LazyTrieData::ready(block2.trie_data()));

        // Build expected trie data for new chain
        let mut new_trie_data = BTreeMap::new();
        new_trie_data.insert(1, LazyTrieData::ready(block1a.trie_data()));
        new_trie_data.insert(2, LazyTrieData::ready(block2a.trie_data()));

        // Build expected execution outcome for reorg chains (first_block matches first block
        // number)
        let reorg_execution_outcome = ExecutionOutcome {
            receipts: vec![vec![], vec![]],
            requests: vec![Requests::default(), Requests::default()],
            first_block: 1,
            ..Default::default()
        };

        assert_eq!(
            chain_reorg.to_chain_notification(),
            CanonStateNotification::Reorg {
                old: Arc::new(Chain::new(
                    vec![block1.recovered_block().clone(), block2.recovered_block().clone()],
                    reorg_execution_outcome.clone(),
                    old_trie_data,
                )),
                new: Arc::new(Chain::new(
                    vec![block1a.recovered_block().clone(), block2a.recovered_block().clone()],
                    reorg_execution_outcome,
                    new_trie_data,
                ))
            }
        );
    }

    #[test]
    fn n42_lean_chain_notification_skips_execution_outcomes() {
        let mut test_block_builder: TestBlockBuilder = TestBlockBuilder::default();
        let block5 = test_block_builder.get_executed_block_with_number(5, B256::random());
        let block6 =
            test_block_builder.get_executed_block_with_number(6, block5.recovered_block.hash());
        let blocks = vec![block5.clone(), block6.clone()];

        // Lean: same blocks and trie data, an empty outcome starting at the first block.
        let lean = NewCanonicalChain::blocks_to_chain_with(&blocks, true);
        assert_eq!(lean.range(), 5..=6);
        assert_eq!(lean.tip().hash(), block6.recovered_block.hash());
        assert_eq!(lean.first().hash(), block5.recovered_block.hash());
        assert_eq!(lean.trie_data().keys().copied().collect::<Vec<_>>(), vec![5, 6]);
        assert_eq!(
            lean.execution_outcome(),
            &ExecutionOutcome { first_block: 5, ..Default::default() }
        );
        assert!(lean.execution_outcome().receipts.is_empty());
        assert!(lean.execution_outcome().bundle.is_empty());

        // Not lean: the upstream outcome, one receipt and request list per block.
        let full = NewCanonicalChain::blocks_to_chain_with(&blocks, false);
        assert_eq!(full.range(), 5..=6);
        assert_eq!(
            full.execution_outcome(),
            &ExecutionOutcome {
                receipts: vec![vec![], vec![]],
                requests: vec![Requests::default(), Requests::default()],
                first_block: 5,
                ..Default::default()
            }
        );
        assert_eq!(lean.blocks(), full.blocks());

        // A single block also works in lean mode.
        let single = NewCanonicalChain::blocks_to_chain_with(&blocks[..1], true);
        assert_eq!(single.range(), 5..=5);
        assert_eq!(single.execution_outcome().first_block, 5);
    }

    #[test]
    fn test_to_chain_notification_carries_prepared_bal() {
        let mut test_block_builder: TestBlockBuilder = TestBlockBuilder::default();
        let block0 = test_block_builder.get_executed_block_with_number(0, B256::random());
        let block1 = test_block_builder
            .get_executed_block_with_number(1, block0.recovered_block.hash())
            .with_bal(Some(Arc::new(DecodedEvmBal::new(
                Arc::default(),
                Bytes::from_static(&[0xc0]),
            ))));

        let chain = NewCanonicalChain::Commit { new: vec![block0, block1.clone()] };
        let CanonStateNotification::Commit { new } = chain.to_chain_notification() else {
            panic!("expected a commit notification")
        };

        // Only the block whose payload carried a BAL contributes one.
        assert_eq!(new.bals().len(), 1);
        assert_eq!(new.bal_at(1), block1.bal());

        let mut blocks_and_bals = new.blocks_and_bals();
        let (block, bal) = blocks_and_bals.next().expect("block with BAL");
        assert_eq!(block.hash(), block1.recovered_block.hash());
        assert_eq!(Some(bal), block1.bal());
        assert!(blocks_and_bals.next().is_none());
    }
}
