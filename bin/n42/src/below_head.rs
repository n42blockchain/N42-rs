// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The blocks below the head a started node files again.
//!
//! Executing a block takes the state and the execution result of its parent.
//! The result is read from the header above the parent; the state is filed here
//! from the QMDB log, for the blocks from the head down to the `safe` one the
//! database keeps.

use alloy_primitives::B256;

/// How many blocks below the head are filed at most.
pub const MOST: u64 = 16;

/// A block below the head.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Below {
    /// Its number.
    pub number: u64,
    /// Its hash.
    pub hash: B256,
    /// The root of its state, as a header above it carries it.
    pub root: B256,
}

/// The blocks to file, newest first, and the first one that is missing with
/// the reason, if any.
///
/// `safe` is the database's safe block (`None`: none kept, so the genesis is
/// taken). `hash_at` reads a canonical hash, `root_after` the state root of a
/// canonical block from the header that carries it.
pub fn to_file(
    head: u64,
    safe: Option<u64>,
    hash_at: impl Fn(u64) -> Option<B256>,
    root_after: impl Fn(u64) -> Option<B256>,
) -> (Vec<Below>, Option<(u64, B256, String)>) {
    let safe = safe.unwrap_or(0).min(head);
    let lowest = safe.max(head.saturating_sub(MOST));
    let mut blocks = Vec::new();
    for number in (lowest..head).rev() {
        let Some(hash) = hash_at(number) else {
            return (blocks, Some((number, B256::ZERO, "the database has no canonical hash".into())));
        };
        let Some(root) = root_after(number) else {
            return (blocks, Some((number, hash, "no header carries its state root".into())));
        };
        blocks.push(Below { number, hash, root });
    }
    let missing = (lowest > safe).then(|| {
        let number = lowest - 1;
        (number, hash_at(number).unwrap_or_default(), format!("more than {MOST} blocks stand above the safe block {safe}"))
    });
    (blocks, missing)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hash(number: u64) -> Option<B256> {
        Some(B256::from(alloy_primitives::U256::from(number + 1000)))
    }

    fn root(number: u64) -> Option<B256> {
        Some(B256::from(alloy_primitives::U256::from(number + 2000)))
    }

    fn numbers(blocks: &[Below]) -> Vec<u64> {
        blocks.iter().map(|block| block.number).collect()
    }

    #[test]
    fn the_blocks_down_to_the_safe_one_are_named_newest_first() {
        let (blocks, missing) = to_file(10, Some(8), hash, root);
        assert_eq!((numbers(&blocks), missing), (vec![9, 8], None));
        assert_eq!(blocks[0], Below { number: 9, hash: hash(9).unwrap(), root: root(9).unwrap() });
        // Nothing stands above the safe block, or the chain is at its genesis.
        assert_eq!(to_file(10, Some(10), hash, root), (vec![], None));
        assert_eq!(to_file(0, None, hash, root), (vec![], None));
        // A safe number above the head is no reason to fail.
        assert_eq!(to_file(10, Some(12), hash, root), (vec![], None));
        assert_eq!(numbers(&to_file(3, None, hash, root).0), [2, 1, 0]);
    }

    #[test]
    fn what_cannot_be_named_is_said() {
        let (blocks, missing) = to_file(100, Some(84), hash, root);
        assert_eq!((blocks.len(), missing), (16, None));
        let (blocks, missing) = to_file(100, Some(83), hash, root);
        assert_eq!(numbers(&blocks).last(), Some(&84));
        assert_eq!(missing.map(|(number, at, _)| (number, at)), Some((83, hash(83).unwrap())));
        let (blocks, missing) = to_file(10, Some(6), |n| (n != 8).then(|| hash(n)).flatten(), root);
        assert_eq!((numbers(&blocks), missing.map(|(number, ..)| number)), (vec![9], Some(8)));
        let (blocks, missing) = to_file(10, Some(6), hash, |n| (n != 9).then(|| root(n)).flatten());
        assert_eq!((blocks.len(), missing.map(|(number, ..)| number)), (0, Some(9)));
    }
}
