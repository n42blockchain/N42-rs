// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Tests of the committed-range import (`n42Engine_importRange`).

use super::*;

fn genesis(config: serde_json::Value) -> alloy_genesis::Genesis {
    let mut genesis = alloy_genesis::Genesis::default();
    genesis.config.chain_id = 1143;
    for (key, value) in config.as_object().expect("an object") {
        genesis.config.extra_fields.insert(key.clone(), value.clone());
    }
    genesis
}

/// On a chain with deferred execution the range import is not offered,
/// whether the environment asks for it or not, and also while the fork is
/// still ahead. Elsewhere the environment decides.
#[test]
fn a_chain_with_deferred_execution_is_never_offered_the_range_import() {
    let profile1 = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../crates/n42/qmdb-reth/testdata/profile1/gov5/V1/genesis_8s.json");
    let profile1: alloy_genesis::Genesis =
        serde_json::from_slice(&std::fs::read(profile1).expect("the profile-1 genesis")).expect("json");
    let from_genesis = genesis(serde_json::json!({ "stateScheme": "qmdb", "deferredExecutionTime": 0 }));
    let later = genesis(serde_json::json!({ "stateScheme": "qmdb", "deferredExecutionTime": 4_000_000_000u64 }));
    for (chain, what) in [(&profile1, "profile 1"), (&from_genesis, "from genesis"), (&later, "a later fork")] {
        assert!(!offered(chain, true), "{what}: asked for");
        assert!(!offered(chain, false), "{what}: not asked for");
    }
    let plain = genesis(serde_json::json!({ "stateScheme": "qmdb" }));
    assert!(offered(&plain, true), "no deferred execution: as asked");
    assert!(!offered(&plain, false), "no deferred execution: as asked");
}
