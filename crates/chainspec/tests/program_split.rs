// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Which of the two programs a genesis belongs to: `n42` or the Ethereum program `reth`.

use reth_chainspec::{
    qmdb::{is_ethereum_network, is_n42_chain},
    DEV, HOLESKY, HOODI, MAINNET, N42, N42_DEVNET, SEPOLIA,
};

#[test]
fn every_chain_belongs_to_its_program() {
    for spec in [&MAINNET, &SEPOLIA, &HOLESKY, &HOODI] {
        assert!(is_ethereum_network(spec) && !is_n42_chain(spec), "{}", spec.chain);
    }
    for spec in [&N42, &N42_DEVNET] {
        assert!(is_n42_chain(spec) && !is_ethereum_network(spec), "{}", spec.chain);
    }
    assert!(!is_n42_chain(&DEV));

    // The files of N42's fleets and of gov5's chains.
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("res/genesis");
    let mut seen = 0;
    for dir in [dir.clone(), dir.join("gov5")] {
        for file in std::fs::read_dir(dir).unwrap().map(|entry| entry.unwrap().path()) {
            let name = file.file_name().unwrap().to_str().unwrap().to_string();
            if name == "n42_devnet_validators.json" || !name.ends_with(".json") || !(name.starts_with("n42_") || file.parent().unwrap().ends_with("gov5")) {
                continue;
            }
            let Ok(genesis) = serde_json::from_slice::<alloy_genesis::Genesis>(&std::fs::read(&file).unwrap()) else { continue };
            assert!(is_n42_chain(&genesis.into()), "{name}");
            seen += 1;
        }
    }
    assert!(seen >= 10, "{seen}");
}

/// Mainnet's blob parameters change at its two blob-parameter forks.
#[test]
fn the_ethereum_networks_carry_their_blob_schedule() {
    for spec in [&MAINNET, &SEPOLIA, &HOLESKY, &HOODI] {
        let max: Vec<_> = spec.blob_params.scheduled.iter().map(|(_, params)| params.max_blob_count).collect();
        assert_eq!(max, [15, 21], "{}", spec.chain);
    }
}

/// Ethereum's rule on request contracts is on in the Ethereum programs only.
#[test]
fn only_the_ethereum_programs_enforce_the_request_contracts() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").canonicalize().unwrap();
    let mut dirs: Vec<_> = ["bin", "crates", "vendor"].map(|dir| root.join(dir)).into();
    let mut callers = Vec::new();
    while let Some(dir) = dirs.pop() {
        for path in std::fs::read_dir(dir).unwrap().map(|entry| entry.unwrap().path()) {
            if path.is_dir() {
                dirs.push(path);
            } else if path.extension().is_some_and(|ext| ext == "rs") &&
                std::fs::read_to_string(&path).unwrap().contains("enforce_request_contracts()")
            {
                callers.push(path.strip_prefix(&root).unwrap().to_str().unwrap().to_string());
            }
        }
    }
    callers.sort();
    let definition = "vendor/dependency-repairs/evm2-1.0.0/src/block/ethereum/execution.rs";
    let this = "crates/chainspec/tests/program_split.rs";
    assert_eq!(callers, ["bin/reth/src/main.rs", this, "crates/n42/ef-tests/src/main.rs", definition]);
}
