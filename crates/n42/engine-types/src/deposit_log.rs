// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Whether a transaction's logs may stand in a block under EIP-6110. The
//! builder asks before it takes a transaction in.

use alloy_primitives::{Address, Log};
use evm2::block::ethereum::execution::{block_requests_from_receipts, BlockExecutionContext, BlockSystemCalls};

/// Whether the executor refuses a block for `logs`, a transaction's: its own
/// decoder says so, over a receipt with these logs. Only for a block that has
/// deposit requests (Prague).
pub(crate) fn refused(contract: Address, logs: &[Log]) -> bool {
    if !logs.iter().any(|log| log.address == contract) {
        return false;
    }
    let receipt = n42_tx_types::Receipt { success: true, logs: logs.to_vec(), ..Default::default() };
    let context = BlockExecutionContext {
        // Without them the decoder asks for nothing; their values are not read.
        system_calls: Some(BlockSystemCalls { parent_hash: Default::default(), parent_beacon_block_root: None }),
        deposit_contract_address: Some(contract),
        ..Default::default()
    };
    block_requests_from_receipts(evm2::SpecId::PRAGUE, context, &[receipt]).is_err()
}
