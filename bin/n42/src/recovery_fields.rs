// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The requests hash and gas a restart files for a recovery block under
//! deferred execution.

use alloy_primitives::B256;

/// What a restart files for a recovery block: `reexecuted` is `None` when
/// the chain's requests hash is not deferred (the neutral
/// [`n42_engine_types::executed_fields::NO_REQUESTS_HASH`] and the receipts'
/// gas), else the block's re-execution. A failed re-execution is an error the
/// start stops on, never the empty hash: on a profile-1 chain (AM25) a
/// requests hash that is not known is not the hash of no requests, and filing
/// that would refuse the child that carries the real one.
pub fn head_requests_and_gas(
    reexecuted: Option<Result<(B256, u64), String>>,
    receipts_gas_used: u64,
) -> Result<(B256, u64), String> {
    match reexecuted {
        None => Ok((n42_engine_types::executed_fields::NO_REQUESTS_HASH, receipts_gas_used)),
        Some(Ok(found)) => Ok(found),
        Some(Err(err)) => Err(format!(
            "could not re-execute the block for its deferred requests hash ({err}); filing the hash of no requests \
             would refuse a child that carries a real one, so the start stops"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_unknown_requests_hash_is_never_filed_as_no_requests() {
        let carried = alloy_primitives::b256!("741d3494622761bc51c82f22f656426c4e0027347e1acaf89bd400586fb66b3d");
        // A head that made a request (or the child of one): its own hash.
        assert_eq!(head_requests_and_gas(Some(Ok((carried, 881_280))), 231_030), Ok((carried, 881_280)));
        assert_eq!(
            head_requests_and_gas(Some(Ok((n42_engine_types::executed_fields::NO_REQUESTS_HASH, 21_000))), 21_000),
            Ok((n42_engine_types::executed_fields::NO_REQUESTS_HASH, 21_000))
        );
        // Re-execution failed: an error, never the empty hash.
        assert!(head_requests_and_gas(Some(Err("state pruned".into())), 231_030).is_err());
        // Not deferred: the neutral hash and the receipts' gas.
        assert_eq!(
            head_requests_and_gas(None, 231_030),
            Ok((n42_engine_types::executed_fields::NO_REQUESTS_HASH, 231_030))
        );
    }
}
