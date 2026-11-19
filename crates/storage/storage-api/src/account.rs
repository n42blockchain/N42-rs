use alloc::{
    collections::{BTreeMap, BTreeSet},
    vec::Vec,
};
use alloy_primitives::{Address, BlockNumber};
use auto_impl::auto_impl;
use core::ops::{RangeBounds, RangeInclusive};
use reth_db_models::AccountBeforeTx;
use reth_primitives_traits::Account;
use reth_storage_errors::provider::ProviderResult;

/// N42: `()` under a name, for the provider delegation macros (`$ret:path`).
pub type N42Unit = ();

/// Account reader
#[auto_impl(&, Arc, Box)]
pub trait AccountReader {
    /// Get basic account information.
    ///
    /// Returns `None` if the account doesn't exist.
    fn basic_account(&self, address: &Address) -> ProviderResult<Option<Account>>;

    /// N42: a hint that `address` will be read soon. A layer that holds the account
    /// probes for it (bringing its lines into the cache) and returns `true`; one that
    /// does not passes the hint to the layer beneath and returns that layer's answer.
    /// Never materialises anything, never changes a read's answer or a counter, and
    /// never waits on a lock. The default does nothing.
    fn n42_prefetch_account(&self, _address: &Address) -> bool {
        false
    }

    /// N42: [`Self::basic_account`] for many addresses at once, for a caller that knows
    /// its reads ahead (the leader's execution batches, `N42_EXEC_READ_BATCH`). Every
    /// `out[i]` that is `None` on entry and that this provider answers is set to
    /// `Some(answer)`, the answer `basic_account(&addresses[i])` gives; an entry already
    /// `Some` is left as it is, and an entry left `None` (a read that failed) is the
    /// caller's to read through `basic_account`, which reports the error. A layered
    /// provider resolves what it holds and passes the rest beneath, so that the
    /// addresses' independent cache misses overlap instead of following each other.
    /// The default reads each address in turn. `addresses` and `out` have equal lengths.
    fn n42_basic_accounts(&self, addresses: &[Address], out: &mut [Option<Option<Account>>]) {
        for (address, slot) in addresses.iter().zip(out.iter_mut()) {
            if slot.is_none() &&
                let Ok(answer) = self.basic_account(address)
            {
                *slot = Some(answer);
            }
        }
    }
}

/// Account reader
#[auto_impl(&, Arc, Box)]
pub trait AccountExtReader {
    /// Iterate over account changesets and return all account address that were changed.
    fn changed_accounts_with_range(
        &self,
        _range: RangeInclusive<BlockNumber>,
    ) -> ProviderResult<BTreeSet<Address>>;

    /// Get basic account information for multiple accounts. A more efficient version than calling
    /// [`AccountReader::basic_account`] repeatedly.
    ///
    /// Returns `None` if the account doesn't exist.
    fn basic_accounts(
        &self,
        _iter: impl IntoIterator<Item = Address>,
    ) -> ProviderResult<Vec<(Address, Option<Account>)>>;

    /// Iterate over account changesets and return all account addresses that were changed alongside
    /// each specific set of blocks.
    ///
    /// NOTE: Get inclusive range of blocks.
    fn changed_accounts_and_blocks_with_range(
        &self,
        range: RangeInclusive<BlockNumber>,
    ) -> ProviderResult<BTreeMap<Address, Vec<BlockNumber>>>;
}

/// `AccountChange` reader
#[auto_impl(&, Arc, Box)]
pub trait ChangeSetReader {
    /// Iterate over account changesets and return the account state from before this block.
    fn account_block_changeset(
        &self,
        block_number: BlockNumber,
    ) -> ProviderResult<Vec<AccountBeforeTx>>;

    /// Search the block's changesets for the given address, and return the result.
    ///
    /// Returns `None` if the account was not changed in this block.
    fn get_account_before_block(
        &self,
        block_number: BlockNumber,
        address: Address,
    ) -> ProviderResult<Option<AccountBeforeTx>>;

    /// Get all account changesets in a range of blocks.
    ///
    /// Accepts any range type that implements `RangeBounds<BlockNumber>`, including:
    /// - `Range<BlockNumber>` (e.g., `0..100`)
    /// - `RangeInclusive<BlockNumber>` (e.g., `0..=99`)
    /// - `RangeFrom<BlockNumber>` (e.g., `0..`) - iterates until exhausted
    ///
    /// If there is no start bound, 0 is used as the start block.
    ///
    /// Returns a vector of (`block_number`, changeset) pairs.
    fn account_changesets_range(
        &self,
        range: impl RangeBounds<BlockNumber>,
    ) -> ProviderResult<Vec<(BlockNumber, AccountBeforeTx)>>;
}
