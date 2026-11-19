//! State access for EVM execution.

use crate::StateProvider;
use alloc::boxed::Box;
use alloy_primitives::{Address, BlockNumber, StorageKey, StorageValue, B256};
use core::ops::Deref;
use reth_primitives_traits::{Account, Bytecode};
use reth_storage_errors::provider::ProviderResult;

/// Provides the state necessary for EVM execution.
#[auto_impl::auto_impl(&, Arc, Box)]
pub trait EvmStateProvider {
    /// Returns the account, or `None` if it does not exist.
    fn basic_account(&self, address: &Address) -> ProviderResult<Option<Account>>;

    /// Returns the block hash, or `None` if the block does not exist.
    fn block_hash(&self, number: BlockNumber) -> ProviderResult<Option<B256>>;

    /// Returns bytecode by its hash.
    fn bytecode_by_hash(&self, code_hash: &B256) -> ProviderResult<Option<Bytecode>>;

    /// Returns the storage value of the given account and slot.
    fn storage(
        &self,
        account: Address,
        storage_key: StorageKey,
    ) -> ProviderResult<Option<StorageValue>>;

    /// N42: the account reader's hint (`AccountReader::n42_prefetch_account`). The
    /// default does nothing.
    fn n42_prefetch_account(&self, _address: &Address) -> bool {
        false
    }

    /// N42: the account reader's bulk read (`AccountReader::n42_basic_accounts`). The
    /// default reads each unanswered address in turn.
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

/// Type-erased provider for EVM execution.
pub type EvmStateProviderBox = Box<dyn EvmStateProvider + Send>;

/// Adapts an owned or borrowed full state provider for EVM execution.
#[derive(Debug, Clone, Copy)]
pub struct EvmStateProviderAdapter<P>(pub P);

impl<P> Deref for EvmStateProviderAdapter<P> {
    type Target = P;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<P: StateProvider> EvmStateProvider for EvmStateProviderAdapter<P> {
    fn basic_account(&self, address: &Address) -> ProviderResult<Option<Account>> {
        self.0.basic_account(address)
    }

    fn n42_prefetch_account(&self, address: &Address) -> bool {
        self.0.n42_prefetch_account(address)
    }

    fn n42_basic_accounts(&self, addresses: &[Address], out: &mut [Option<Option<Account>>]) {
        self.0.n42_basic_accounts(addresses, out)
    }

    fn block_hash(&self, number: BlockNumber) -> ProviderResult<Option<B256>> {
        self.0.block_hash(number)
    }

    fn bytecode_by_hash(&self, code_hash: &B256) -> ProviderResult<Option<Bytecode>> {
        self.0.bytecode_by_hash(code_hash)
    }

    fn storage(
        &self,
        account: Address,
        storage_key: StorageKey,
    ) -> ProviderResult<Option<StorageValue>> {
        self.0.storage(account, storage_key)
    }
}
