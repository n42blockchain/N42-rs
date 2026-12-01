// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! From what the execution client produced to what the commitment consumes.
//!
//! The one question this module answers is *which leaves a block writes*. A
//! QMDB root is a function of every write -- a leaf written with its existing
//! value still consumes a slot and still moves the root -- so this is the
//! block's write set, not merely its state diff, and gov5 has to agree on it.
//!
//! The mapping from the bundle is direct and filters nothing: every account in
//! [`BundleState::state`] writes its leaf (or deletes it), with the slots its
//! storage holds, which are those whose present value differs from the
//! original. What keeps a touched but unchanged account out (a beneficiary
//! credited a zero tip, the existing recipient of a zero-value transfer) is the
//! bundle itself: reth's `BundleState::apply_transitions_and_create_reverts`
//! (reth v2.10.0, `crates/trie/common/src/bundle_state/bundle_state.rs`)
//! inserts an account only when its transition has a revert, and the evm2
//! batches' bundle keeps only an account a change moved
//! (`n42_engine_types::batch_state::BatchState::take_bundle`). So an unchanged
//! account writes no leaf on any import path (pinned by
//! `n42_engine_types::parallel_build::tests::an_unchanged_account_writes_no_leaf_on_any_import_path`).
//!
//! gov5 (`IntraBlockState.computeRootViaComputer`) writes every account in its
//! dirty set, and its serial path dirties an account whose first access in a
//! block is a zero `AddBalance`. It leaves such an account out only under its
//! gated rule (`UnchangedAccountNoOpTime`, decided on every gov5 path by
//! `IntraBlockState.ApplyUnchangedAccountRule`); the two clients' roots agree
//! on a block that touches an unchanged account only where that rule is
//! active (`docs/audit/2026-10-5m/R3_E2.md`). Slots agree either way: gov5's
//! `dirtyStorage` holds only stores that changed the value.
//!
//! What cannot be reconstructed from a bundle is the full pre-block slot set
//! of a self-destructed contract, which gov5 wipes leaf by leaf. Post-EIP-6780
//! a contract can only self-destruct in the transaction that created it, so it
//! has no pre-block slots and the two agree; a chain that re-enables the old
//! semantics would need a storage enumerator here.

use alloy_primitives::{address, Address, B256, U256};
use n42_qmdb_state::{AccountState, BlockChanges};
use reth_trie::bundle_state::BundleState;
use n42_twig_core::qmdb_compat::QmdbOps;

/// The leaves a block writes, from the bundle its execution left behind.
pub fn changes_from_bundle(bundle: &BundleState) -> BlockChanges {
    let mut changes = BlockChanges::new();
    for (address, account) in &bundle.state {
        match &account.info {
            Some(info) => {
                tracing::debug!(
                    target: "n42.qmdb.changes",
                    %address, nonce = info.nonce, balance = %info.balance, code_hash = %info.code_hash,
                    "leaf: account",
                );
                // A bundle account is a state object gov5 would hold, and every
                // state object it holds is `Initialised`: live even when empty.
                changes.set_account_initialised(
                    *address,
                    AccountState {
                        nonce: info.nonce,
                        balance: info.balance,
                        code_hash: info.code_hash,
                    },
                );
            }
            // Destroyed, or touched while not existing. gov5 deletes in both
            // cases, and deleting an absent leaf is a no-op in both trees.
            None => {
                tracing::debug!(target: "n42.qmdb.changes", %address, "leaf: account deleted");
                changes.delete_account(*address);
            }
        }
        for (slot, value) in &account.storage {
            tracing::debug!(
                target: "n42.qmdb.changes",
                %address, slot = %B256::from(slot.to_be_bytes::<32>()), value = %value.present_value,
                "leaf: slot",
            );
            changes.set_storage(
                *address,
                B256::from(slot.to_be_bytes::<32>()),
                value.present_value,
            );
        }
    }
    changes
}

/// The leaves a block writes, from its execution, under the rules of the fork
/// it executed in.
///
/// `prague_active` adds the one leaf revm's bundle cannot show: see
/// [`with_prague_system_caller`]. Pass [`system_caller_leaf_at`], not bare
/// Prague activation: under Glamsterdam gov5 makes no value transfer from the
/// system address (`internal/blockhelp.go:94`) and writes no such leaf.
pub fn changes_from_execution(bundle: &BundleState, prague_active: bool) -> BlockChanges {
    let mut changes = changes_from_bundle(bundle);
    if prague_active {
        with_prague_system_caller(&mut changes);
    }
    changes
}

/// The leaf operations of [`changes_from_execution`], built in parallel
/// straight from the bundle and sorted by key: the same operations
/// `changes_from_execution(bundle, prague).operations()` yields (a test
/// says so), without the change set in between. On a 147,000-account block
/// the change set (48 ms, two `BTreeMap`s) and its `operations()` (27 ms,
/// a keccak and an encoding per leaf, serial) were 75 ms of the follower's
/// 190 ms root phase; here the leaves are keyed and encoded on the worker
/// pool and sorted there too.
pub fn sorted_operations_from_execution(bundle: &BundleState, prague_active: bool) -> QmdbOps {
    let accounts: Vec<(&Address, &reth_trie::bundle_state::BundleAccount)> = bundle.state.iter().collect();
    sorted_operations_from_accounts(&accounts, prague_active)
}

/// [`sorted_operations_from_execution`] over a block's accounts given as a
/// list rather than one bundle: each address at most once, as a bundle's map
/// holds it. The leader's output shards (`N42_OUTPUT_SHARDS`) hand their
/// accounts here directly, so the root does not wait for them to be merged
/// into one `BundleState`.
pub fn sorted_operations_from_accounts(
    accounts: &[(&Address, &reth_trie::bundle_state::BundleAccount)],
    prague_active: bool,
) -> QmdbOps {
    sorted_operations_from_accounts_timed(accounts, prague_active).0
}

/// Where [`sorted_operations_from_accounts_timed`] spent its time, microseconds:
/// the leaves keyed and encoded on the worker pool, the chunks joined into one
/// arena (serial), and the sort (on the pool).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct OpsSplit {
    /// The parallel encode of every account's leaves.
    pub encode_us: u64,
    /// The chunks' arenas joined into one.
    pub concat_us: u64,
    /// The sort by key.
    pub sort_us: u64,
}

/// [`sorted_operations_from_accounts`], timed in its three pieces.
pub fn sorted_operations_from_accounts_timed(
    accounts: &[(&Address, &reth_trie::bundle_state::BundleAccount)],
    prague_active: bool,
) -> (QmdbOps, OpsSplit) {
    let at = std::time::Instant::now();
    let pieces = encode_account_pieces(accounts, prague_active);
    let encoded = std::time::Instant::now();
    let mut ops = QmdbOps::concat(pieces);
    if prague_active {
        push_prague_system_caller(&mut ops);
    }
    let joined = std::time::Instant::now();
    ops.sort();
    let split = OpsSplit {
        encode_us: encoded.duration_since(at).as_micros() as u64,
        concat_us: joined.duration_since(encoded).as_micros() as u64,
        sort_us: joined.elapsed().as_micros() as u64,
    };
    (ops, split)
}

/// A block's output-shard accounts encoded and sorted before the block's
/// executor has finished (`N42_ROOT_OPS_AHEAD`): what
/// [`sorted_operations_from_accounts`] makes of them, less the system caller's
/// leaf, ready for [`Self::finish`] to replace the accounts the executor
/// changed again and add the ones it alone wrote.
#[derive(Debug, Default)]
pub struct OpsAhead {
    ops: QmdbOps,
    /// The encode and the sort, microseconds (the join is in `encode_us`).
    pub encode_us: u64,
    /// See `encode_us`.
    pub sort_us: u64,
}

/// [`OpsAhead`] over `accounts` (each address once, as in a bundle's map).
pub fn operations_ahead(accounts: &[(&Address, &reth_trie::bundle_state::BundleAccount)], prague_active: bool) -> OpsAhead {
    let at = std::time::Instant::now();
    let mut ops = QmdbOps::concat(encode_account_pieces(accounts, prague_active));
    let encoded = std::time::Instant::now();
    ops.sort();
    OpsAhead {
        ops,
        encode_us: encoded.duration_since(at).as_micros() as u64,
        sort_us: encoded.elapsed().as_micros() as u64,
    }
}

/// Room [`operations_ahead_by_parts`] keeps in its arena for the operations
/// [`OpsAhead::finish_in_place`] adds: at most `ops` more operations whose
/// values total at most `bytes`. Too little room only costs a reallocation.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct OpsRoom {
    /// More operations.
    pub ops: usize,
    /// More value bytes.
    pub bytes: usize,
}

impl OpsRoom {
    /// The longest leaf value: a gov5 account leaf (a storage leaf is 32).
    const LEAF_MAX: usize = 76;

    /// Room for the operations of accounts holding `slots` storage slots in
    /// all, and the system caller's leaf.
    pub const fn for_accounts(accounts: usize, slots: usize) -> Self {
        let ops = accounts + slots + 1;
        Self { ops, bytes: ops * Self::LEAF_MAX }
    }
}

/// [`operations_ahead`] over accounts given as `parts` disjoint parts that
/// together hold every account once (`walk(part, f)` calls `f` on each of
/// part `part`'s accounts): each part walked and encoded on the worker pool,
/// without first listing every account in one vector, which was serial
/// (`N42_ROOT_OPS_PER_SHARD`). The arena keeps `room` for the finish. The
/// same operations as [`operations_ahead`] over the parts' accounts listed
/// in any order: the leaves are the same, their keys are distinct, and the
/// sort leaves distinct keys in their one order.
pub fn operations_ahead_by_parts<W>(parts: usize, walk: W, prague_active: bool, room: OpsRoom) -> OpsAhead
where
    W: Fn(usize, &mut dyn FnMut(&Address, &reth_trie::bundle_state::BundleAccount)) + Sync,
{
    use rayon::prelude::*;
    let at = std::time::Instant::now();
    let pieces: Vec<QmdbOps> = (0..parts)
        .into_par_iter()
        .map(|part| {
            let mut ops = QmdbOps::new();
            walk(part, &mut |address, account| encode_account_into(&mut ops, address, account, prague_active));
            ops
        })
        .collect();
    let mut ops = QmdbOps::concat_reserving(pieces, room.ops, room.bytes);
    let encoded = std::time::Instant::now();
    ops.sort();
    OpsAhead {
        ops,
        encode_us: encoded.duration_since(at).as_micros() as u64,
        sort_us: encoded.elapsed().as_micros() as u64,
    }
}

impl OpsAhead {
    /// The block's operations: the accounts encoded ahead less `replaced`
    /// (accounts of theirs the executor changed afterwards, as they were
    /// encoded), plus `newer` (every account the executor's residual left:
    /// the ones it alone wrote and the replaced ones as the merge leaves them)
    /// and, on a Prague block, the system caller's leaf. Equal to
    /// [`sorted_operations_from_accounts`] over the block's whole view, when
    /// `replaced` and `newer` name the same addresses and the accounts
    /// encoded ahead are the rest of the view.
    pub fn finish(
        self,
        replaced: &[(&Address, &reth_trie::bundle_state::BundleAccount)],
        newer: &[(&Address, &reth_trie::bundle_state::BundleAccount)],
        prague_active: bool,
    ) -> QmdbOps {
        let (dropped, extra) = finish_parts(replaced, newer, prague_active);
        self.ops.merge_sorted(extra, &dropped)
    }

    /// [`Self::finish`] merging in place (`QmdbOps::merge_sorted_in_place`):
    /// no second span vector, and no reallocation of the values when the
    /// operations were encoded with room for the residual's
    /// ([`operations_ahead_by_parts`]). The same operations
    /// (`N42_ROOT_OPS_PER_SHARD`).
    pub fn finish_in_place(
        mut self,
        replaced: &[(&Address, &reth_trie::bundle_state::BundleAccount)],
        newer: &[(&Address, &reth_trie::bundle_state::BundleAccount)],
        prague_active: bool,
    ) -> QmdbOps {
        let (dropped, extra) = finish_parts(replaced, newer, prague_active);
        self.ops.merge_sorted_in_place(extra, &dropped);
        self.ops
    }
}

/// What [`OpsAhead::finish`] merges: the keys of `replaced` (sorted) and the
/// sorted operations of `newer` with, on a Prague block, the system caller's.
fn finish_parts(
    replaced: &[(&Address, &reth_trie::bundle_state::BundleAccount)],
    newer: &[(&Address, &reth_trie::bundle_state::BundleAccount)],
    prague_active: bool,
) -> (Vec<n42_twig_core::Hash>, QmdbOps) {
    use n42_twig_core::qmdb_compat::{gov5_account_key, gov5_storage_key};
    let mut dropped: Vec<n42_twig_core::Hash> = Vec::with_capacity(replaced.len());
    for (address, account) in replaced {
        // The system caller's account leaf was never encoded on a Prague
        // block; a key that is not there is passed over.
        dropped.push(gov5_account_key(&address.0 .0));
        for slot in account.storage.keys() {
            dropped.push(gov5_storage_key(&address.0 .0, &B256::from(slot.to_be_bytes::<32>()).0));
        }
    }
    dropped.sort_unstable();
    let mut extra = QmdbOps::concat(encode_account_pieces(newer, prague_active));
    if prague_active {
        push_prague_system_caller(&mut extra);
    }
    extra.sort();
    (dropped, extra)
}

/// The system caller's leaf as gov5 writes it on a Prague block (see
/// [`PRAGUE_SYSTEM_CALLER`]).
fn push_prague_system_caller(ops: &mut QmdbOps) {
    use n42_twig_core::qmdb_compat::{encode_gov5_account_value_into, gov5_account_key};
    ops.push_with(gov5_account_key(&PRAGUE_SYSTEM_CALLER.0 .0), |out| {
        encode_gov5_account_value_into(out, 0, &U256::ZERO.to_be_bytes::<32>(), &alloy_primitives::KECCAK256_EMPTY.0)
    });
}

/// Every account's leaves keyed and encoded, a chunk of accounts an arena on
/// the worker pool, unsorted; on a Prague block the system caller's account
/// leaf is left out (its storage is not), for the caller to write once.
fn encode_account_pieces(accounts: &[(&Address, &reth_trie::bundle_state::BundleAccount)], prague_active: bool) -> Vec<QmdbOps> {
    use rayon::prelude::*;
    // Each chunk of accounts writes its leaves into an arena of its own on
    // the worker pool, and the chunks are joined into one: a block's
    // operations are a few hundred allocations, not one a value, and so is
    // the forest record that keeps them (BREAKTHROUGH_DESIGN 10.39).
    let encode = |chunk: &[(&Address, &reth_trie::bundle_state::BundleAccount)]| {
            let slots: usize = chunk.iter().map(|(_, account)| account.storage.len()).sum();
            // An account leaf is at most 76 bytes, typically ~10; a storage leaf is 32.
            let mut ops = QmdbOps::with_capacity(chunk.len() + slots, chunk.len() * 16 + slots * 32);
            for (address, account) in chunk {
                encode_account_into(&mut ops, address, account, prague_active);
            }
            ops
    };
    // A near-empty block's handful of accounts on the calling thread
    // (`n42_twig_core::qmdb_compat::small_apply_ops`): the hand-off to the
    // pool costs more than the encoding.
    if n42_twig_core::qmdb_compat::pooled(accounts.len()) {
        accounts.par_chunks(ACCOUNTS_PER_CHUNK).map(encode).collect()
    } else {
        accounts.chunks(ACCOUNTS_PER_CHUNK).map(encode).collect()
    }
}

/// One account's leaves appended to `ops`: its account leaf (a deletion when
/// it has no info; left out for the system caller on a Prague block, which
/// the caller writes once) and a leaf a storage slot.
fn encode_account_into(ops: &mut QmdbOps, address: &Address, account: &reth_trie::bundle_state::BundleAccount, prague_active: bool) {
    use n42_twig_core::qmdb_compat::{encode_gov5_account_value_into, gov5_account_key, gov5_storage_key};
    // The system caller's leaf is written by the caller, as gov5 writes it,
    // over whatever the execution left for that address.
    let skip = prague_active && *address == PRAGUE_SYSTEM_CALLER;
    if !skip {
        let key = gov5_account_key(&address.0 .0);
        // A bundle account is a state object gov5 would hold, live
        // even when empty (`set_account_initialised`); a missing info
        // deletes the leaf.
        match account.info.as_ref() {
            Some(info) => ops.push_with(key, |out| {
                encode_gov5_account_value_into(out, info.nonce, &info.balance.to_be_bytes::<32>(), &info.code_hash.0)
            }),
            None => ops.push(key, None),
        }
    }
    for (slot, value) in &account.storage {
        let key = gov5_storage_key(&address.0 .0, &B256::from(slot.to_be_bytes::<32>()).0);
        if value.present_value.is_zero() {
            ops.push(key, None);
        } else {
            ops.push(key, Some(&value.present_value.to_be_bytes::<32>()));
        }
    }
}

/// Accounts a worker writes into one arena in [`sorted_operations_from_accounts`].
const ACCOUNTS_PER_CHUNK: usize = 1024;

/// `SYSTEM_ADDRESS` (EIP-4788): the caller of every system call.
pub const PRAGUE_SYSTEM_CALLER: Address = address!("fffffffffffffffffffffffffffffffffffffffe");

/// The caller of Prague's end-of-block system calls, as gov5 writes it.
///
/// EIP-7002 and EIP-7251 are executed by calling the request contracts from
/// `SYSTEM_ADDRESS`. Erigon's `SysCallContract` (gov5 `ProcessPragueSystemCalls`)
/// loads that caller as a state object, which puts it in the journal's dirty
/// set, and gov5's root computer writes every dirty account — so every Prague
/// block on a gov5 chain writes `0xffff…fffe` as a live, empty account: nonce
/// 0, balance 0, no code — a one-byte leaf, `[0x00]`, since gov5's
/// `isAccountEmpty` spares an initialised account and `MarshalV2` encodes an
/// empty field bitmap. reth's `SystemCaller` deliberately removes the
/// system address from the state after each call, so it never reaches the
/// bundle. Measured on the devnet: this leaf was the entire difference
/// between the two clients' roots for block 1.
///
/// EIP-4788 and EIP-2935 do not contribute it: gov5 writes those slots
/// directly (`SetState`, `StoreParentBlockHash`) rather than through a call.
///
/// Only before Glamsterdam: under `IsGlamsterdam` gov5's `SysCallContract`
/// (`internal/blockhelp.go:94`) makes no value transfer from the system
/// address, so it is never touched and its leaf is never written. Callers
/// decide with [`system_caller_leaf_at`].
pub fn with_prague_system_caller(changes: &mut BlockChanges) {
    changes.set_account_initialised(
        PRAGUE_SYSTEM_CALLER,
        AccountState {
            nonce: 0,
            balance: U256::ZERO,
            code_hash: alloy_primitives::KECCAK256_EMPTY,
        },
    );
}

/// Whether a block at `timestamp` writes the system caller's leaf
/// ([`with_prague_system_caller`]): Prague is active and gov5's
/// `IsGlamsterdam` is not. This is the flag every `prague_active` parameter
/// in this module takes.
///
/// gov5 drops the leaf under Glamsterdam on every chain, native ones
/// included: its end-of-block system calls then make no value transfer from
/// `SYSTEM_ADDRESS` (`internal/blockhelp.go:94`, "the system address is then
/// never touched and stays out of the EIP-7928 block access list"). Writing
/// it anyway was the whole block-1 root split of the mv4h3 mixed round.
pub fn system_caller_leaf_at<C>(chain_spec: &C, timestamp: u64) -> bool
where
    C: reth_chainspec::EthereumHardforks + reth_chainspec::EthChainSpec + ?Sized,
{
    chain_spec.is_prague_active_at_timestamp(timestamp)
        && !reth_chainspec::qmdb::glamsterdam_active_at(chain_spec.genesis(), timestamp)
}

pub use n42_qmdb_state::changes_from_alloc;

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_genesis::GenesisAccount;
    use alloy_primitives::{keccak256, Address, U256};
    use std::collections::BTreeMap;

    const KECCAK_EMPTY: B256 = alloy_primitives::KECCAK256_EMPTY;
    use reth_trie::bundle_state::BundleBuilder;
    use evm2::evm::AccountInfo;

    const ALICE: Address = Address::with_last_byte(1);
    const BOB: Address = Address::with_last_byte(2);

    fn info(nonce: u64, balance: u64) -> AccountInfo {
        AccountInfo {
            nonce,
            balance: U256::from(balance),
            code_hash: KECCAK_EMPTY,
            code: None,
            ..Default::default()
        }
    }

    #[test]
    fn a_prague_block_writes_the_system_caller_as_an_empty_live_account() {
        let bundle = BundleState::default();
        let without = changes_from_execution(&bundle, false);
        assert_eq!(without.len(), 0);
        let with = changes_from_execution(&bundle, true);
        assert_eq!(with.len(), 1);
        // Live and empty, not deleted: gov5's root computer sees a state
        // object, and an object is a leaf.
        assert_eq!(
            with.account(&PRAGUE_SYSTEM_CALLER),
            Some(Some(&AccountState {
                nonce: 0,
                balance: U256::ZERO,
                code_hash: alloy_primitives::KECCAK256_EMPTY,
            }))
        );
        // And it is a leaf, not a deletion: gov5's `[0x00]`.
        let ops = with.operations();
        assert_eq!(ops.len(), 1);
        assert_eq!(ops[0].value.as_deref(), Some(&[0u8][..]));
    }

    /// gov5 writes every touched account, changed or not, and the root moves
    /// either way. Filtering unchanged ones out here would agree with gov5 on
    /// state and disagree with it on the root.
    #[test]
    fn a_touched_but_unchanged_account_is_still_written() {
        let bundle = BundleBuilder::new(0..=0)
            .state_present_account_info(ALICE, info(1, 100))
            .state_original_account_info(ALICE, info(1, 100))
            .build();
        let changes = changes_from_bundle(&bundle);
        assert_eq!(
            changes.accounts.get(&ALICE).copied().flatten(),
            Some(AccountState {
                nonce: 1,
                balance: U256::from(100u64),
                code_hash: KECCAK_EMPTY
            }),
        );
    }

    #[test]
    fn a_destroyed_account_deletes_its_leaf_and_zeroes_its_slots() {
        let bundle = BundleBuilder::new(0..=0)
            .state_original_account_info(BOB, info(3, 7))
            .state_storage(BOB, std::iter::once((U256::from(1u64), (U256::from(9u64), U256::ZERO))).collect())
            .build();
        // No present info: the account is gone.
        let changes = changes_from_bundle(&bundle);
        assert_eq!(changes.accounts.get(&BOB), Some(&None));
        let slots = changes.storage.get(&BOB).expect("its slots are named");
        assert_eq!(slots.get(&B256::with_last_byte(1)), Some(&U256::ZERO));
        // And the operation for that slot is a deletion, not a zero leaf.
        let deletions = changes.operations().iter().filter(|op| op.value.is_none()).count();
        assert_eq!(deletions, 2, "account leaf and slot leaf both deleted");
    }

    #[test]
    fn storage_keys_are_big_endian_slot_numbers() {
        let bundle = BundleBuilder::new(0..=0)
            .state_present_account_info(ALICE, info(1, 1))
            .state_storage(
                ALICE,
                std::iter::once((U256::from(0x1234u64), (U256::ZERO, U256::from(42u64)))).collect(),
            )
            .build();
        let changes = changes_from_bundle(&bundle);
        let mut expected = [0u8; 32];
        expected[30] = 0x12;
        expected[31] = 0x34;
        assert_eq!(
            changes.storage[&ALICE].get(&B256::from(expected)),
            Some(&U256::from(42u64))
        );
    }

    #[test]
    fn a_genesis_alloc_is_block_zero() {
        let mut alloc = BTreeMap::new();
        alloc.insert(
            ALICE,
            GenesisAccount {
                balance: U256::from(1_000u64),
                nonce: Some(5),
                code: Some(alloy_primitives::Bytes::from_static(&[0x60, 0x00])),
                storage: Some([(B256::with_last_byte(1), B256::with_last_byte(9))].into()),
                private_key: None,
            },
        );
        alloc.insert(
            BOB,
            GenesisAccount {
                balance: U256::from(7u64),
                ..Default::default()
            },
        );
        let changes = changes_from_alloc(&alloc);

        let alice = changes.accounts[&ALICE].unwrap();
        assert_eq!(alice.nonce, 5);
        assert_eq!(alice.code_hash, keccak256([0x60, 0x00]));
        assert_eq!(
            changes.storage[&ALICE][&B256::with_last_byte(1)],
            U256::from(9u64)
        );

        let bob = changes.accounts[&BOB].unwrap();
        assert_eq!(bob.nonce, 0);
        assert_eq!(bob.code_hash, KECCAK_EMPTY, "no code means the empty-code hash");
        assert!(!changes.storage.contains_key(&BOB));
    }

    /// Block 1 of the mv4h3 mixed round (`n42_devnet_mobileanchor.json`, an
    /// empty block led by a Rust validator): the faucet and coinbase rewards,
    /// the EIP-2935 parent hash and the EIP-4788 timestamp. The parent beacon
    /// root is zero, so its slot does not change and is no leaf.
    fn mv4h3_block1() -> BundleState {
        let contract = |code_hash: B256| AccountInfo { nonce: 1, code_hash, ..Default::default() };
        let history = address!("0000F90827F1C53a10cb7A02335B175320002935");
        let beacon_roots = address!("000F3df6D732807Ef1319fB7B8bB8522d0Beac02");
        let genesis_hash = U256::from_be_bytes(
            alloy_primitives::b256!("9e8628a6dae0ce078dbd21b2e0d91c3f4389272aa597efae3a499b5ac62ffc95").0,
        );
        let coinbase = U256::from_be_bytes(
            alloy_primitives::b256!("1111111200000000000000000000000000000000000000000de0b6b3a763ffff").0,
        );
        BundleBuilder::new(1..=1)
            .state_present_account_info(
                address!("42e9819036f61bF665D5f727E8C03121f12f586e"),
                AccountInfo { balance: U256::from(10u64).pow(U256::from(18u64)), ..info(0, 0) },
            )
            .state_present_account_info(
                address!("70997970C51812dc3A010C7d01b50e0d17dc79C8"),
                AccountInfo { balance: coinbase, ..info(0, 0) },
            )
            .state_present_account_info(
                history,
                contract(alloy_primitives::b256!("6e49e66782037c0555897870e29fa5e552daf4719552131a0abce779daec0a5d")),
            )
            .state_storage(history, std::iter::once((U256::ZERO, (U256::ZERO, genesis_hash))).collect())
            .state_present_account_info(
                beacon_roots,
                contract(alloy_primitives::b256!("f57acd40259872606d76197ef052f3d35588dadf919ee1f0e3cb9b62d3f4b02c")),
            )
            .state_storage(
                beacon_roots,
                std::iter::once((U256::from(0xb68u64), (U256::ZERO, U256::from(1_738_984_984u64)))).collect(),
            )
            .build()
    }

    fn mobileanchor_spec(glamsterdam_time: u64) -> reth_chainspec::ChainSpec {
        let mut json: serde_json::Value =
            serde_json::from_str(include_str!("../../../chainspec/res/genesis/n42_devnet_mobileanchor.json"))
                .expect("the bundled genesis parses");
        json["config"]["glamsterdamTime"] = glamsterdam_time.into();
        let genesis: alloy_genesis::Genesis = serde_json::from_value(json).expect("a genesis");
        reth_chainspec::ChainSpec::from(genesis)
    }

    /// gov5 writes no system caller leaf on a Glamsterdam block
    /// (`internal/blockhelp.go:94`): the same block is 7 operations before
    /// `glamsterdamTime` and 6 from it, and the 6 give the root gov5 computed
    /// for mv4h3's block 1 while the 7 give the one the Rust leader sealed
    /// (`audit-notes/devnet/mv4h3-trace2`).
    #[test]
    fn glamsterdam_blocks_write_no_system_caller_leaf() {
        const TIMESTAMP: u64 = 1_738_984_984;
        let bundle = mv4h3_block1();
        let roots = |spec: &reth_chainspec::ChainSpec| {
            let leaf = system_caller_leaf_at(spec, TIMESTAMP);
            let ops = sorted_operations_from_execution(&bundle, leaf);
            assert_eq!(ops.len(), changes_from_execution(&bundle, leaf).operations().len());
            let alloc = changes_from_alloc(&reth_chainspec::EthChainSpec::genesis(spec).alloc);
            let mut forest = n42_qmdb_state::QmdbForest::genesis(B256::ZERO, &alloc).expect("the genesis forest");
            assert_eq!(
                forest.root(),
                alloy_primitives::b256!("7b6c2f95e3dbb93a6419dddc7d609cf93cb2042b78efe87f896e5eaf924a3d0e"),
            );
            let len = ops.len();
            (len, forest.compute_operations(B256::ZERO, ops).expect("block 1 applies").root)
        };

        let before = mobileanchor_spec(TIMESTAMP + 1);
        assert!(system_caller_leaf_at(&before, TIMESTAMP));
        assert_eq!(
            roots(&before),
            (7, alloy_primitives::b256!("fdde74e11142de98afb80d8e46c75456c0cb98b29d404f574e0e4c27a2bb7e36")),
        );

        let from = mobileanchor_spec(TIMESTAMP);
        assert!(!system_caller_leaf_at(&from, TIMESTAMP));
        assert_eq!(
            roots(&from),
            (6, alloy_primitives::b256!("19dfd6adf18753bbb1e500c273e3f8bb90d30b199105a9098693cd04eb145b03")),
        );
    }

}

#[cfg(test)]
mod state_commit_bench {
    //! `cargo test -p n42-qmdb-reth --release state_commit_bench -- --ignored --nocapture`:
    //! where the follower's QMDB root phase goes for a bench-tier block
    //! (147,000 accounts touched: 14,000 created, 133,000 updated) on a tree
    //! that already holds a few million accounts.
    use super::*;
    use alloy_primitives::{Address, B256, U256};
    use n42_qmdb_state::QmdbForest;
    use evm2::evm::AccountInfo;
    use reth_trie::bundle_state::{BundleAccount, BundleState};

    fn addr(i: u64) -> Address {
        let mut a = [0u8; 20];
        a[..8].copy_from_slice(&(i.wrapping_mul(0x9e3779b97f4a7c15)).to_be_bytes());
        a[12..].copy_from_slice(&i.to_be_bytes());
        Address::from(a)
    }

    fn bundle(ids: impl Iterator<Item = u64>, existed: bool) -> BundleState {
        let mut b = BundleState::default();
        for i in ids {
            let info = AccountInfo { balance: U256::from(1_000_000u64 + i), nonce: i % 7, ..Default::default() };
            let original = existed.then(|| AccountInfo { balance: U256::from(i), nonce: i % 7, ..Default::default() });
            b.state.insert(addr(i), BundleAccount::new(original, Some(info), Default::default(), reth_trie::bundle_state::AccountStatus::Changed));
        }
        b
    }

    #[test]
    fn sorted_operations_are_the_change_sets_operations() {
        // Updated accounts, new accounts, a deleted one, an empty-but-live
        // one, storage with a zero (deleting) slot, and the system caller
        // both present in the bundle and absent.
        let mut b = bundle(0..500, true);
        for (a, acc) in bundle(10_000..10_200, false).state {
            b.state.insert(a, acc);
        }
        b.state.insert(addr(77), BundleAccount::new(Some(AccountInfo::default()), None, Default::default(), reth_trie::bundle_state::AccountStatus::Destroyed));
        b.state.insert(addr(78), BundleAccount::new(None, Some(AccountInfo::default()), Default::default(), reth_trie::bundle_state::AccountStatus::InMemoryChange));
        let mut storage = std::collections::HashMap::default();
        storage.insert(U256::from(1), reth_trie::bundle_state::StorageSlot::new_changed(U256::ZERO, U256::from(9)));
        storage.insert(U256::from(2), reth_trie::bundle_state::StorageSlot::new_changed(U256::from(5), U256::ZERO));
        b.state.insert(addr(79), BundleAccount::new(Some(AccountInfo::default()), Some(AccountInfo::default()), storage, reth_trie::bundle_state::AccountStatus::Changed));
        for prague in [false, true] {
            let mut with_caller = b.clone();
            with_caller.state.insert(PRAGUE_SYSTEM_CALLER, BundleAccount::new(None, Some(AccountInfo { nonce: 3, ..Default::default() }), Default::default(), reth_trie::bundle_state::AccountStatus::Changed));
            for bundle in [&b, &with_caller] {
                let mut expected = changes_from_execution(bundle, prague).operations();
                expected.sort_unstable_by_key(|op| op.key);
                let got = sorted_operations_from_execution(bundle, prague);
                assert_eq!(got.len(), expected.len(), "count (prague {prague})");
                for ((key, value), e) in got.iter().zip(&expected) {
                    assert_eq!(*key, e.key, "key (prague {prague})");
                    assert_eq!(value, e.value.as_deref(), "value (prague {prague})");
                }
            }
        }
    }

    /// `N42_ROOT_OPS_AHEAD`: the shards' accounts encoded ahead, finished with
    /// the residual's (accounts it alone wrote, accounts it changed again with
    /// storage on both sides, a deleted one, the system caller on either
    /// side), equal the operations of the whole view, with and without Prague.
    #[test]
    fn operations_ahead_finished_equal_the_whole_views() {
        let slot = |n: u64, from: u64, to: u64| {
            (U256::from(n), reth_trie::bundle_state::StorageSlot::new_changed(U256::from(from), U256::from(to)))
        };
        let mut shards = bundle(0..3000, true);
        let with_storage = |slots: Vec<(U256, reth_trie::bundle_state::StorageSlot)>| {
            BundleAccount::new(Some(AccountInfo::default()), Some(AccountInfo { nonce: 1, ..Default::default() }), slots.into_iter().collect(), reth_trie::bundle_state::AccountStatus::Changed)
        };
        shards.state.insert(addr(5), with_storage(vec![slot(1, 0, 9), slot(2, 5, 0)]));
        shards.state.insert(addr(6), with_storage(vec![slot(3, 1, 2)]));
        // The residual: accounts only it wrote, accounts of the shards it
        // changed again (one with storage of its own over the shard's), a
        // deletion.
        let mut residual = bundle(20_000..20_010, false);
        for i in [7u64, 900, 2999] {
            let over = AccountInfo { balance: U256::from(7_000_000 + i), nonce: 99, ..Default::default() };
            residual.state.insert(addr(i), BundleAccount::new(None, Some(over), Default::default(), reth_trie::bundle_state::AccountStatus::Changed));
        }
        residual.state.insert(addr(5), with_storage(vec![slot(2, 5, 4), slot(8, 0, 1)]));
        residual.state.insert(addr(20_011), BundleAccount::new(Some(AccountInfo::default()), None, Default::default(), reth_trie::bundle_state::AccountStatus::Destroyed));
        for caller_in in [None, Some(true), Some(false)] {
            let (mut shards, mut residual) = (shards.clone(), residual.clone());
            let caller = BundleAccount::new(None, Some(AccountInfo { nonce: 3, ..Default::default() }), Default::default(), reth_trie::bundle_state::AccountStatus::Changed);
            match caller_in {
                Some(true) => drop(shards.state.insert(PRAGUE_SYSTEM_CALLER, caller)),
                Some(false) => drop(residual.state.insert(PRAGUE_SYSTEM_CALLER, caller)),
                None => {}
            }
            // The merge's view: a shard account the residual changed again is
            // the residual's value over the shard's original, with the storage
            // of both (`output_shards::overlaid`).
            let overlaid = |account: &BundleAccount, over: &BundleAccount| {
                let mut merged = over.clone();
                merged.original_info = account.original_info.clone();
                let mut storage = account.storage.clone();
                storage.extend(over.storage.iter().map(|(slot, value)| (*slot, *value)));
                merged.storage = storage;
                merged
            };
            let overlaps: Vec<(Address, BundleAccount)> = residual
                .state
                .iter()
                .filter_map(|(address, over)| shards.state.get(address).map(|account| (*address, overlaid(account, over))))
                .collect();
            let mut view: Vec<(&Address, &BundleAccount)> =
                shards.state.iter().filter(|(address, _)| !residual.state.contains_key(*address)).collect();
            let newer: Vec<(&Address, &BundleAccount)> = residual
                .state
                .iter()
                .filter(|(address, _)| !shards.state.contains_key(*address))
                .chain(overlaps.iter().map(|(address, account)| (address, account)))
                .collect();
            view.extend(newer.iter().copied());
            let replaced: Vec<(&Address, &BundleAccount)> =
                residual.state.keys().filter_map(|address| shards.state.get_key_value(address)).collect();
            assert!(!replaced.is_empty() && !newer.is_empty());
            let ahead_accounts: Vec<(&Address, &BundleAccount)> = shards.state.iter().collect();
            for prague in [false, true] {
                let expected = sorted_operations_from_accounts(&view, prague);
                let got = operations_ahead(&ahead_accounts, prague).finish(&replaced, &newer, prague);
                assert!(got.is_sorted(), "caller {caller_in:?}, prague {prague}");
                assert_eq!(got, expected, "caller {caller_in:?}, prague {prague}");
                // `N42_ROOT_OPS_PER_SHARD`: the same accounts in parts (cut
                // unevenly, the last one always empty), encoded a part each
                // and finished in place, with no room, too little and enough.
                for (parts, room) in [(1usize, OpsRoom::default()), (7, OpsRoom { ops: 3, bytes: 10 }), (64, OpsRoom::for_accounts(40, 40))] {
                    let part_of = |i: usize| match parts {
                        1 => 0,
                        _ if i % 5 == 0 => 0,
                        _ => (i * 31 + i / 7) % (parts - 1),
                    };
                    let by_parts = operations_ahead_by_parts(
                        parts,
                        |part, f| {
                            for (i, (address, account)) in ahead_accounts.iter().enumerate() {
                                if part_of(i) == part {
                                    f(address, account);
                                }
                            }
                        },
                        prague,
                        room,
                    );
                    let in_place = by_parts.finish_in_place(&replaced, &newer, prague);
                    assert!(in_place.is_sorted(), "parts {parts}, caller {caller_in:?}, prague {prague}");
                    assert_eq!(in_place, expected, "parts {parts}, caller {caller_in:?}, prague {prague}");
                }
            }
        }
    }

    #[test]
    #[ignore = "timing"]
    fn where_the_root_phase_goes() {
        // A tree with 3,000,000 accounts, in blocks of 147,000.
        let genesis = changes_from_bundle(&bundle(0..1000, false));
        let mut forest = QmdbForest::genesis(B256::ZERO, &genesis).expect("genesis");
        let mut parent = B256::ZERO;
        let mut next = 1000u64;
        for n in 1..=20u64 {
            let changes = changes_from_bundle(&bundle(next..next + 147_000, false));
            let hash = B256::from(U256::from(n));
            forest.apply(parent, hash, n, &changes).expect("apply");
            forest.set_canonical(hash).expect("canonical");
            parent = hash;
            next += 147_000;
        }
        // The block under test: 133,000 updates of existing accounts, 14,000 new.
        let mut b = bundle(1000..134_000, true);
        for (a, acc) in bundle(next..next + 14_000, false).state {
            b.state.insert(a, acc);
        }
        for round in 0..3 {
            let at = std::time::Instant::now();
            let changes = changes_from_execution(&b, true);
            let t_changes = at.elapsed();
            let at = std::time::Instant::now();
            let ops = changes.operations();
            let t_ops = at.elapsed();
            let at = std::time::Instant::now();
            let mut sorted = ops.clone();
            sorted.sort_unstable_by_key(|o| o.key);
            let t_sort = at.elapsed();
            let at = std::time::Instant::now();
            let sorted_ops = sorted_operations_from_execution(&b, true);
            let t_sorted = at.elapsed();
            let at = std::time::Instant::now();
            let prepared = if round % 2 == 0 {
                forest.compute(parent, &changes).expect("compute")
            } else {
                forest.compute_operations(parent, sorted_ops).expect("compute_operations")
            };
            let t_compute = at.elapsed();
            let at = std::time::Instant::now();
            let hash = B256::from(U256::from(100 + round));
            forest.insert(hash, 21 + round as u64, prepared).expect("insert");
            forest.set_canonical(hash).expect("canonical");
            let t_insert = at.elapsed();
            parent = hash;
            eprintln!(
                "round {round}: changes_from_execution {t_changes:?} | operations() {t_ops:?} ({} ops) | sort alone {t_sort:?} | sorted_operations_from_execution {t_sorted:?} | {} {t_compute:?} | insert+canonical {t_insert:?}",
                ops.len(), if round % 2 == 0 { "forest.compute(changes)" } else { "forest.compute_operations(sorted)" }
            );
        }
    }
}
