//! State access for EVM execution.

use crate::StateProvider;
use alloc::boxed::Box;
use alloy_primitives::{Address, BlockNumber, StorageKey, StorageValue, B256, KECCAK256_EMPTY};
use core::ops::Deref;
use reth_primitives_traits::{Account, Bytecode};
use reth_storage_errors::provider::{ProviderError, ProviderResult};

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
}

/// N42: `BLOCKHASH` named a block whose hash this node does not know. The
/// provider does not know which block asks; the block executor adds it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnknownBlockHash {
    /// The number of the block asked for.
    pub asked: BlockNumber,
}

impl core::fmt::Display for UnknownBlockHash {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "the hash of block {} is not known here", self.asked)
    }
}

impl core::error::Error for UnknownBlockHash {}

/// N42: an account names a code hash whose bytecode this node does not hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnknownCode {
    /// The code hash asked for.
    pub code_hash: B256,
}

impl core::fmt::Display for UnknownCode {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "the bytecode of code hash {} is not known here", self.code_hash)
    }
}

impl core::error::Error for UnknownCode {}

/// N42: `code` as it was read for `code_hash`, or [`UnknownCode`] when there
/// is none for a hash other than that of empty code and zero.
pub(crate) fn known_code(
    code_hash: &B256,
    code: Option<Bytecode>,
) -> ProviderResult<Option<Bytecode>> {
    match code {
        None if *code_hash != KECCAK256_EMPTY && !code_hash.is_zero() => {
            Err(ProviderError::other(UnknownCode { code_hash: *code_hash }))
        }
        code => Ok(code),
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

    /// N42: a hash that is not known here is an error, never `None`. The
    /// `BLOCKHASH` opcode asks only for the 256 blocks below the executing
    /// one, all of which exist, and the database above turns `None` into the
    /// zero hash: the block would execute on a wrong value and file a wrong
    /// root. An error is internal, so no block is judged by it. The zero hash
    /// is what a placeholder header below a snapshot's window holds.
    fn block_hash(&self, number: BlockNumber) -> ProviderResult<Option<B256>> {
        match self.0.block_hash(number)? {
            Some(hash) if !hash.is_zero() => Ok(Some(hash)),
            _ => Err(ProviderError::other(UnknownBlockHash { asked: number })),
        }
    }

    /// N42: a code hash without bytecode is an error, never `None`, which the
    /// database above turns into empty code. Only the hash of empty code and
    /// the zero hash (no code recorded) have none. An error is internal, so
    /// no block is judged by it, and the caches above keep nothing for it.
    fn bytecode_by_hash(&self, code_hash: &B256) -> ProviderResult<Option<Bytecode>> {
        known_code(code_hash, self.0.bytecode_by_hash(code_hash)?)
    }

    fn storage(
        &self,
        account: Address,
        storage_key: StorageKey,
    ) -> ProviderResult<Option<StorageValue>> {
        self.0.storage(account, storage_key)
    }
}
