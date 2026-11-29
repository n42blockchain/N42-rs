// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! TEST ONLY: a forest that files one block's root with one bit flipped, so
//! a round can check that a member whose filed root differs from its tree
//! (mxa3 block 75, 2026-11-29) stops, restarts and rejoins.
//!
//! Compiled only with the `test-hooks` feature (`cargo build --release -p n42
//! --features test-hooks`); without it only the names below exist, and
//! `bin/n42` refuses to start when [`ENV`] is set. With it, off unless BOTH
//! the environment variable [`ENV`] and the `n42 node` flag [`FLAG`] are
//! given, and refused on any chain whose id is not in [`TEST_CHAIN_IDS`]
//! (`configure`; `bin/n42` refuses to start on a half-configured or refused
//! one). Nothing in this crate reads the
//! environment: a forest flips a root only when it was armed
//! ([`crate::QmdbForest::arm_test_mislabel`]).
//!
//! `N42_TEST_QMDB_MISLABEL_AT=<block number>`: the first time this process
//! files a block of that number, the record keeps its root with the lowest
//! bit flipped; the tree and the root handed back to the caller are left as
//! computed. It fires once per process, and not at all once the marker file
//! ([`MARKER_FILE`], beside the forest's files) exists, so the block re-filed
//! after the restart keeps its true root.

#[cfg(feature = "test-hooks")]
use std::path::PathBuf;
#[cfg(feature = "test-hooks")]
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(feature = "test-hooks")]
use std::sync::Arc;

#[cfg(feature = "test-hooks")]
use alloy_primitives::B256;

/// The environment variable that names the block.
pub const ENV: &str = "N42_TEST_QMDB_MISLABEL_AT";

/// The `n42 node` flag that has to accompany [`ENV`].
pub const FLAG: &str = "--test-qmdb-mislabel";

/// The chain ids the injector may run on: the dev chain (1143), the usual
/// local test ids, and 4242, the id a profile-1 genesis built for an
/// injection round carries -- the equivocation injector's list
/// (`n42_h2_node::test_equivocate`). 1144, the standard profile-1 chain, is
/// not a test chain.
pub const TEST_CHAIN_IDS: &[u64] = &[1143, 1337, 4242, 31337];

/// Written beside the forest's files when the injector fires.
pub const MARKER_FILE: &str = "test-qmdb-mislabel.fired";

/// The block number to mislabel, if this process runs the injector: `env` is
/// [`ENV`]'s value, `flag` whether [`FLAG`] was given. Either alone is
/// refused rather than ignored, as is a chain not in [`TEST_CHAIN_IDS`].
#[cfg(feature = "test-hooks")]
pub fn configure(env: Option<&str>, flag: bool, chain_id: u64) -> Result<Option<u64>, String> {
    let env = env.map(str::trim).filter(|value| !value.is_empty());
    match (env, flag) {
        (None, false) => Ok(None),
        (None, true) => Err(format!("{FLAG} given without {ENV}=<block number>")),
        (Some(_), false) => Err(format!("{ENV} is set but {FLAG} was not given; both are required")),
        (Some(value), true) => {
            if !TEST_CHAIN_IDS.contains(&chain_id) {
                return Err(format!(
                    "refusing to mislabel a QMDB root on chain {chain_id}: the injector runs only on {TEST_CHAIN_IDS:?}"
                ));
            }
            match value.parse::<u64>() {
                Ok(block) if block > 0 => Ok(Some(block)),
                _ => Err(format!("{ENV}={value:?}: expected a block number above 0")),
            }
        }
    }
}

/// An armed injector: which block, where its marker goes, and whether it
/// fired. Clones share the fired flag, so a forest rebuilt in the same
/// process does not fire again.
#[cfg(feature = "test-hooks")]
#[derive(Debug, Clone)]
pub struct TestMislabel {
    block: u64,
    marker: Option<PathBuf>,
    fired: Arc<AtomicBool>,
}

#[cfg(feature = "test-hooks")]
impl TestMislabel {
    /// Arms the injector for `block`; `marker` is the file whose existence
    /// means it already fired (in this process or an earlier one).
    pub fn new(block: u64, marker: Option<PathBuf>) -> Self {
        Self { block, marker, fired: Arc::new(AtomicBool::new(false)) }
    }

    /// The block it mislabels.
    pub const fn block(&self) -> u64 {
        self.block
    }

    /// Whether it fired in this process.
    pub fn fired(&self) -> bool {
        self.fired.load(Ordering::SeqCst)
    }

    /// The root to file for block `number` whose computed root is `root`:
    /// `root` with its lowest bit flipped the first time `number` is the
    /// armed block, `root` otherwise.
    pub(crate) fn filed_root(&self, number: u64, block_hash: B256, root: B256) -> B256 {
        if number != self.block || self.fired() {
            return root;
        }
        if self.marker.as_ref().is_some_and(|marker| marker.exists()) {
            self.fired.store(true, Ordering::SeqCst);
            return root;
        }
        if self.fired.swap(true, Ordering::SeqCst) {
            return root;
        }
        if let Some(marker) = &self.marker
            && let Err(error) = std::fs::write(marker, format!("{number} {block_hash}\n"))
        {
            tracing::warn!(target: "n42.qmdb", %error, marker = %marker.display(), "TEST ONLY: could not write the mislabel injector's marker");
        }
        let mut bytes = root.0;
        bytes[31] ^= 1;
        let flipped = B256::from(bytes);
        tracing::warn!(
            target: "n42.qmdb",
            block = number, %block_hash, computed = %root, filed = %flipped,
            "TEST ONLY: QMDB mislabel injector fired: this block's root is filed with one bit flipped ({ENV})",
        );
        flipped
    }
}

#[cfg(all(test, feature = "test-hooks"))]
mod tests {
    use super::*;

    #[test]
    fn configure_needs_both_switches_and_a_test_chain() {
        assert_eq!(configure(None, false, 1), Ok(None));
        assert!(configure(None, true, 4242).is_err());
        assert!(configure(Some("12"), false, 4242).is_err());
        assert!(configure(Some("12"), true, 94).is_err(), "gov5's chain is refused");
        assert!(configure(Some("12"), true, 1144).is_err(), "the standard profile-1 chain is refused");
        assert!(configure(Some("12"), true, 1).is_err(), "Ethereum is refused");
        assert!(configure(Some("x"), true, 4242).is_err());
        assert!(configure(Some("0"), true, 4242).is_err());
        assert_eq!(configure(Some(" 12 "), true, 4242), Ok(Some(12)));
        assert_eq!(configure(Some(""), false, 1144), Ok(None));
    }

    #[test]
    fn fires_once_and_not_after_its_marker() {
        let dir = std::env::temp_dir().join(format!("n42-qmdb-mislabel-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let marker = dir.join(MARKER_FILE);
        let root = B256::repeat_byte(0x42);
        let armed = TestMislabel::new(7, Some(marker.clone()));
        assert_eq!(armed.filed_root(6, B256::ZERO, root), root);
        let flipped = armed.filed_root(7, B256::ZERO, root);
        assert_ne!(flipped, root);
        assert_eq!((flipped.0[31] ^ root.0[31], flipped.0[..31] == root.0[..31]), (1, true));
        assert_eq!(armed.filed_root(7, B256::ZERO, root), root, "once per process");
        assert!(marker.exists());
        // The next process (a restart): the marker keeps it quiet.
        let restarted = TestMislabel::new(7, Some(marker));
        assert_eq!(restarted.filed_root(7, B256::ZERO, root), root);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
