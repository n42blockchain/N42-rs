// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Profile 1's admission rule for self-sponsored EIP-7702 transactions
//! (coordinator ruling n42-b2, after mixed round mx7702).
//!
//! Profile 1's includability check refuses a block in which a recovered
//! EIP-7702 authority is also a sender of that block, the transaction's own
//! sender included (`docs/P1_INCLUDABILITY_DRAFT.md` stage 3,
//! `authority_is_sender`). A type-4 transaction whose authorization list
//! recovers to its own sender can therefore never be included on Profile 1,
//! by any builder, whatever else the block holds: it is decidable from the
//! transaction alone. Admitting it gives the submitter a hash that is never
//! mined, so every admission path refuses it instead: the pool (RPC,
//! devp2p gossip, the validator's forward, a reload of the persisted pool,
//! the re-injection after a reorg), the binary ingest and the builder's
//! queue's reorg door.
//!
//! The cross-transaction half of stage 3 (an authority that is the sender of
//! *another* transaction) is not decidable from one transaction and stays
//! with the builder, which includes one and defers the other.

use alloy_eips::eip7702::SignedAuthorization;
use alloy_primitives::{Address, U256};
use std::sync::atomic::{AtomicBool, Ordering};

/// The refusal, byte-exact across the three clients; JSON-RPC code -32000.
pub const SELF_SPONSORED_AUTHORIZATION: &str = "self-sponsored authorization is not includable on Profile 1";

/// secp256k1's group order.
const SECP256K1_N: U256 = U256::from_be_bytes(alloy_primitives::hex!(
    "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141"
));

static PROFILE1: AtomicBool = AtomicBool::new(false);

/// Whether this node runs a Profile-1 chain (`reth_chainspec::qmdb::is_profile1`
/// of its genesis). Off until the node reads its genesis and says so with
/// [`set_profile1`]; read by the paths that admit transactions without the
/// pool (the binary ingest's direct door, the queue's reorg door).
pub fn profile1() -> bool {
    PROFILE1.load(Ordering::Relaxed)
}

/// Records whether the chain is a Profile-1 chain.
pub fn set_profile1(on: bool) {
    PROFILE1.store(on, Ordering::Relaxed);
}

/// F3: the authority an authorization recovers to under EIP-7702's bounds
/// (y-parity 0 or 1, 0 < r < n, 0 < s <= n/2, ecrecover succeeds); `None`
/// for a tuple execution skips. No chain-id filter: stage 3 counts every
/// tuple that recovers, whatever chain it names.
pub fn recovers(authorization: &SignedAuthorization) -> Option<Address> {
    let (r, s) = (authorization.r(), authorization.s());
    let bounded = authorization.y_parity() <= 1
        && !r.is_zero()
        && r < SECP256K1_N
        && !s.is_zero()
        && s <= SECP256K1_N >> 1;
    if !bounded {
        return None;
    }
    authorization.recover_authority().ok()
}

/// Whether `tx`, sent by `sender`, carries an authorization that recovers
/// to `sender` itself. One ecrecover per authorization at most, stopping at
/// the first that names the sender; a transaction without an authorization
/// list costs nothing. An authorization that does not recover is not the
/// sender.
pub fn self_sponsored<T: alloy_consensus::Transaction + ?Sized>(tx: &T, sender: Address) -> bool {
    tx.authorization_list()
        .is_some_and(|list| list.iter().any(|authorization| recovers(authorization) == Some(sender)))
}

/// [`self_sponsored`] on a Profile-1 chain (the process-wide flag): what the
/// paths that bypass the pool refuse.
pub fn refused<T: alloy_consensus::Transaction + ?Sized>(tx: &T, sender: Address) -> bool {
    profile1() && self_sponsored(tx, sender)
}
