//! N42: the frame layout stored beside a block (`frameLayoutCommitted` chains; research).
//!
//! The layout goes into the `Metadata` table under the block's hash, in the transaction that
//! writes the block's header number and body indices, so it commits, or is lost, with the block.
//! That table exists in every datadir and nothing scans it: a chain without the flag writes
//! nothing and its database is unchanged, which a table of its own would not give. Neither
//! reth's body tables nor its static files change.

use alloc::{boxed::Box, format, string::String, vec::Vec};
use alloy_primitives::B256;
use std::sync::OnceLock;

/// The encoded layout committed by a transactions root, if the node holds it.
type Source = dyn Fn(&B256) -> Option<Vec<u8>> + Send + Sync;

static SOURCE: OnceLock<Box<Source>> = OnceLock::new();

/// Installs where the layouts of the blocks being persisted come from; the node does so once, on
/// a chain that commits them. Returns whether it was the first.
pub fn set_source(source: impl Fn(&B256) -> Option<Vec<u8>> + Send + Sync + 'static) -> bool {
    SOURCE.set(Box::new(source)).is_ok()
}

/// The layout of the block with this transactions root: `None` on a chain that stores none,
/// `Some(None)` when it should be stored and is not held.
pub fn layout_to_store(transactions_root: &B256) -> Option<Option<Vec<u8>>> {
    SOURCE.get().map(|source| source(transactions_root))
}

/// Whether this chain stores layouts.
pub fn is_stored() -> bool {
    SOURCE.get().is_some()
}

/// The `Metadata` key of a block's layout.
pub fn key(block: &B256) -> String {
    format!("n42_frame_layout/{block:x}")
}
