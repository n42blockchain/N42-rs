//! N42: the account-history gap of `N42_ACCOUNT_HISTORY=off` (`docs/PERSISTENCE_COST_STUDY.md`).
//!
//! With the mode off a storage-v2 batch does not write `AccountsHistory`; its account changesets
//! are written as before. The first block whose index entries are missing is recorded in
//! `StageCheckpoints` under [`ACCOUNT_HISTORY_GAP_KEY`], in the batch's own MDBX transaction:
//!
//! * historical account reads trust the index only below the gap and answer from a changeset
//!   scan at and above it ([`DatabaseProvider::n42_account_history_info_in_gap`]);
//! * the restart healer leaves the gap alone (`heal_accounts_history`);
//! * an unwind below the gap closes it ([`DatabaseProvider::n42_close_account_history_gap`]).
//!
//! The `IndexAccountHistory` stage checkpoint advances as before, so neither the launch-time
//! pipeline consistency check nor the healer sees a lagging stage.
//!
//! `N42_ACCOUNT_HISTORY_LAG` uses the same marker for an index that is only late: a job beside the
//! persistence loop writes it (`rocksdb/n42_history_lag.rs`), and each batch moves the marker to
//! where the last finished job got to ([`DatabaseProvider::n42_begin_lagging_history`]).

use super::DatabaseProvider;
use crate::{
    providers::n42_persist::{
        account_history_lag, account_history_lag_threads, account_history_scan_max,
        account_history_scan_too_long, history_runs, light_block_txs, ACCOUNT_HISTORY_GAP_KEY,
        ACCOUNT_HISTORY_LAG_KEY,
    },
    providers::StaticFileProvider,
    ChangeSetReader, EitherReader,
};
use alloy_primitives::{Address, BlockNumber};
use reth_db_api::{
    tables,
    transaction::{DbTx, DbTxMut},
};
use reth_node_types::NodeTypes;
use reth_static_file_types::StaticFileSegment;
use reth_stages_types::StageCheckpoint;
use reth_storage_api::HistoryInfo;
use reth_storage_errors::provider::{ProviderError, ProviderResult};

/// The least number of blocks one job may take when it has fallen behind.
const MIN_JOB_LIMIT: u64 = 64;

/// How one persisted batch treats the account-history index while it may lag.
#[derive(Debug, Clone, Copy)]
pub(super) struct LaggingHistory {
    /// The index is complete through this block once the batch is committed.
    indexed_through: BlockNumber,
    /// The batch writes its own entries, as without the mode: the index has caught up and the
    /// mode is not set any more.
    pub(super) write_with_batch: bool,
    /// Hold the changed addresses for the job, up to this many blocks.
    pub(super) hold: Option<usize>,
}

impl<TX: DbTx, N: NodeTypes> DatabaseProvider<TX, N> {
    /// The first block whose `AccountsHistory` entries are missing, if the mode was ever off since
    /// the index was last complete.
    pub(crate) fn n42_account_history_gap(&self) -> ProviderResult<Option<BlockNumber>> {
        Ok(self
            .tx
            .get::<tables::StageCheckpoints>(ACCOUNT_HISTORY_GAP_KEY.to_string())?
            .map(|checkpoint| checkpoint.block_number))
    }

    /// The first block in `from..=to` with an account changeset entry for `address`; an error if
    /// none is found within the first `N42_ACCOUNT_HISTORY_SCAN_MAX` blocks of a longer range.
    fn n42_first_account_change(
        &self,
        address: Address,
        from: BlockNumber,
        to: BlockNumber,
        gap: BlockNumber,
    ) -> ProviderResult<Option<BlockNumber>> {
        if from > to {
            return Ok(None)
        }
        let max = account_history_scan_max();
        for (scanned, block) in (from..=to).enumerate() {
            if scanned as u64 >= max {
                return Err(account_history_scan_too_long(gap, from, to))
            }
            if self.get_account_before_block(block, address)?.is_some() {
                return Ok(Some(block))
            }
        }
        Ok(None)
    }
}

impl<TX: DbTx + 'static, N: NodeTypes> DatabaseProvider<TX, N> {
    /// [`HistoryInfo`] for `address` at `block_number` when the index is missing from `gap`.
    ///
    /// The index is complete below `gap`, so it is consulted with its visible tip lowered to
    /// `gap - 1`; whatever it cannot settle there is settled by the changesets of
    /// `gap..=visible_tip` (or `block_number..=visible_tip` when the read is inside the gap). An
    /// `InChangeset(c)` result means the caller reads block `c`'s changeset, exactly as with a
    /// complete index; a scan that finds nothing within `N42_ACCOUNT_HISTORY_SCAN_MAX` blocks of a
    /// longer range is an error naming the mode, never a guess.
    pub(crate) fn n42_account_history_info_in_gap(
        &self,
        address: Address,
        block_number: BlockNumber,
        lowest_available_block_number: Option<BlockNumber>,
        visible_tip: BlockNumber,
        gap: BlockNumber,
    ) -> ProviderResult<HistoryInfo> {
        if block_number >= gap {
            // No index entry can be trusted here: the account at `block_number` is the value
            // before its first change at or after it, or the latest value if it never changed.
            return Ok(
                match self.n42_first_account_change(address, block_number, visible_tip, gap)? {
                    Some(block) => HistoryInfo::InChangeset(block),
                    None => HistoryInfo::InPlainState,
                },
            )
        }

        let index_tip = visible_tip.min(gap.saturating_sub(1));
        let mut reader = EitherReader::new_accounts_history(self, self.history_rocksdb_snapshot())?;
        let info: HistoryInfo = reader
            .account_history_info(address, block_number, lowest_available_block_number, index_tip)?
            .into();
        Ok(match info {
            // A change in `block_number..gap`: settled by the complete part of the index.
            HistoryInfo::InChangeset(block) => HistoryInfo::InChangeset(block),
            // No change at all before the gap and `block_number` before the first write: the
            // account did not exist yet, wherever in the gap it was first written.
            HistoryInfo::NotYetWritten => HistoryInfo::NotYetWritten,
            // No change in `block_number..gap`: the first change in the gap, if any, holds the
            // value.
            unsettled @ (HistoryInfo::InPlainState | HistoryInfo::MaybeInPlainState) => {
                match self.n42_first_account_change(address, gap, visible_tip, gap)? {
                    Some(block) => HistoryInfo::InChangeset(block),
                    None => unsettled,
                }
            }
        })
    }
}

impl<TX: DbTxMut + DbTx, N: NodeTypes> DatabaseProvider<TX, N> {
    /// Records that the batch starting at `first_block` did not write `AccountsHistory`, unless an
    /// earlier batch already opened the gap.
    pub(crate) fn n42_note_account_history_skipped(
        &self,
        first_block: BlockNumber,
    ) -> ProviderResult<()> {
        if self.n42_account_history_gap()?.is_none() {
            tracing::info!(
                target: "providers::db",
                first_block,
                "N42_ACCOUNT_HISTORY=off: AccountsHistory index missing from this block on"
            );
            self.tx.put::<tables::StageCheckpoints>(
                ACCOUNT_HISTORY_GAP_KEY.to_string(),
                StageCheckpoint::new(first_block),
            )?;
        }
        Ok(())
    }

    /// Decides, before a batch from `first_block` on is written, what it does with the index, and
    /// starts the index job when enough committed blocks wait for it. `None`: the index is not
    /// lagging and nothing changes.
    pub(super) fn n42_begin_lagging_history(
        &self,
        first_block: BlockNumber,
        blocks: u64,
        txs: usize,
    ) -> ProviderResult<Option<LaggingHistory>> {
        let mode = account_history_lag();
        let gap = self.n42_account_history_gap()?;
        // The genesis block's entries are written with it.
        if (mode.is_none() && gap.is_none()) || first_block == 0 {
            return Ok(None)
        }
        let known = self
            .tx
            .get::<tables::StageCheckpoints>(ACCOUNT_HISTORY_LAG_KEY.to_string())?
            .is_some();
        if mode.is_none() && !known {
            // The gap is `N42_ACCOUNT_HISTORY=off`'s, which stays until an unwind.
            return Ok(None)
        }
        let rocksdb = &self.rocksdb_provider;
        if mode.is_none() {
            rocksdb.n42_wait_history_job();
        }
        let committed = first_block.saturating_sub(1);
        let reach = |done: Option<BlockNumber>| match gap {
            Some(gap) => gap.saturating_sub(1).max(done.unwrap_or_default()).min(committed),
            None => committed,
        };
        let limit = mode.map_or(MIN_JOB_LIMIT, |every| every.saturating_mul(2).max(MIN_JOB_LIMIT));
        let hold = limit.saturating_mul(2);
        let (mut done, mut running) = rocksdb.n42_history_job_state()?;
        // More blocks would wait than are held in memory: this batch waits for the job instead, so
        // the lag stays bounded however slow the job is. The job needs nothing of this batch: it
        // reads committed changesets and writes its own rows.
        if running && (committed - reach(done)).saturating_add(blocks) > hold {
            let start = std::time::Instant::now();
            rocksdb.n42_wait_history_job();
            (done, running) = rocksdb.n42_history_job_state()?;
            tracing::info!(
                target: "providers::db",
                first_block,
                hold,
                waited_ms = format_args!("{:.1}", start.elapsed().as_secs_f64() * 1000.0),
                "n42 account history index: the batch waited for the job"
            );
        }
        let mut indexed_through = reach(done);
        // A job takes at least as many blocks as this batch adds, so a lag at its bound shrinks.
        let limit = limit.max(blocks);
        let next = indexed_through + 1..=committed.min(indexed_through.saturating_add(limit));
        // The entries of an unwind in this very transaction are not in the table yet: no job.
        let settled = self.pending_rocksdb_batches.lock().is_empty();
        let sf_provider = self.static_file_provider.clone();
        let changed = move |block| changed_accounts(&sf_provider, block);

        let Some(every) = mode else {
            // Not set any more: catch up in the loop, then write as without the mode.
            if !next.is_empty() && settled {
                let to = *next.end();
                rocksdb.n42_index_history(next, &changed, history_runs(), account_history_lag_threads())?;
                indexed_through = to;
            }
            return Ok(Some(LaggingHistory {
                indexed_through,
                write_with_batch: indexed_through == committed,
                hold: None,
            }))
        };

        let waiting = committed - indexed_through;
        let light = txs < light_block_txs().saturating_mul(blocks as usize);
        // `known`: the healer must know of the mode before entries above the marker exist.
        if known && settled && !running && !next.is_empty() && (waiting >= every || light) {
            rocksdb.n42_start_history_job(
                next,
                changed,
                history_runs(),
                account_history_lag_threads(),
            );
        }
        Ok(Some(LaggingHistory {
            indexed_through,
            write_with_batch: false,
            hold: Some(hold as usize),
        }))
    }

    /// Records how far the index reaches, in the batch's own transaction, and logs it.
    pub(super) fn n42_note_lagging_history(
        &self,
        lag: &LaggingHistory,
        tip: BlockNumber,
    ) -> ProviderResult<()> {
        if lag.write_with_batch {
            self.tx.delete::<tables::StageCheckpoints>(ACCOUNT_HISTORY_GAP_KEY.to_string(), None)?;
            self.tx.delete::<tables::StageCheckpoints>(ACCOUNT_HISTORY_LAG_KEY.to_string(), None)?;
        } else {
            let gap = StageCheckpoint::new(lag.indexed_through + 1);
            for key in [ACCOUNT_HISTORY_GAP_KEY, ACCOUNT_HISTORY_LAG_KEY] {
                self.tx.put::<tables::StageCheckpoints>(key.to_string(), gap)?;
            }
        }
        let indexed_through = if lag.write_with_batch { tip } else { lag.indexed_through };
        reth_storage_api::n42_state::note_history_index(indexed_through);
        tracing::info!(
            target: "providers::db",
            tip,
            indexed_through,
            behind = tip - indexed_through,
            "n42 account history index lag"
        );
        Ok(())
    }

    /// The database was unwound to `tip`: below the gap the index is complete again (the unwind
    /// removed every entry above `tip`), so the gap is closed.
    pub(crate) fn n42_close_account_history_gap(&self, tip: BlockNumber) -> ProviderResult<()> {
        // What a job did above `tip` and no batch has recorded yet is void.
        self.rocksdb_provider.n42_reset_history_lag();
        if self.n42_account_history_gap()?.is_some_and(|gap| tip < gap) {
            self.tx.delete::<tables::StageCheckpoints>(ACCOUNT_HISTORY_GAP_KEY.to_string(), None)?;
            self.tx.delete::<tables::StageCheckpoints>(ACCOUNT_HISTORY_LAG_KEY.to_string(), None)?;
        }
        Ok(())
    }
}

/// The accounts with a changeset entry in `block`; an error if the static files do not hold the
/// block, which must not pass for a block without changes.
pub(super) fn changed_accounts<N: reth_node_types::NodePrimitives>(
    static_files: &StaticFileProvider<N>,
    block: BlockNumber,
) -> ProviderResult<Vec<Address>> {
    let segment = StaticFileSegment::AccountChangeSets;
    if static_files.get_highest_static_file_block(segment).is_none_or(|highest| highest < block) {
        return Err(ProviderError::MissingStaticFileBlock(segment, block))
    }
    static_files.get_segment_provider_for_block(segment, block, None)?;
    Ok(static_files.account_block_changeset(block)?.into_iter().map(|row| row.address).collect())
}
