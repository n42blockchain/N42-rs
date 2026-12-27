// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! `n42` refuses a profile-1 start whose exec-time environment is outside
//! the allowlist (`crates/n42/qmdb-reth/src/profile1.rs` `refuse_env`) before
//! anything is applied or any datadir is opened or created: the given
//! `--datadir` path does not exist afterwards. The refusal names the
//! variable and never its value.

#![allow(missing_docs, unused_crate_dependencies)]

use std::{path::PathBuf, process::Command};

fn genesis() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../crates/n42/qmdb-reth/testdata/profile1/gov5/am39/genesis-mxa1-am39.json")
}

const VALUE: &str = "s3cret-VALUE-0xdeadbeef";

/// Runs `n42 <args>` with only `vars` in its environment.
fn run(args: &[&str], vars: &[(&str, &str)]) -> (bool, String) {
    let mut command = Command::new(env!("CARGO_BIN_EXE_n42"));
    command.args(args).env_clear();
    for (name, value) in vars {
        command.env(name, value);
    }
    let output = command.output().expect("n42 runs");
    (output.status.success(), String::from_utf8_lossy(&output.stderr).into_owned())
}

#[test]
fn init_and_node_refuse_before_the_datadir_exists() {
    let dir = tempfile::tempdir().expect("temp dir");
    let datadir = dir.path().join("datadir");
    let genesis = genesis();
    let (genesis, datadir_str) = (genesis.to_str().expect("utf-8"), datadir.to_str().expect("utf-8"));
    let commands: [Vec<&str>; 2] = [
        vec!["init", "--chain", genesis, "--datadir", datadir_str],
        vec!["node", "--chain", genesis, "--datadir", datadir_str, "--http", "--http.port", "0", "--authrpc.port", "0", "--port", "0"],
    ];
    for args in &commands {
        for name in [
            "N42_STATE_READ_QMDB",
            "N42_PROFILE",
            "N42_P1_MEMORY",
            "RETH_ENGINE_BACKFILL_THRESHOLD",
            "TWIG_NO_SIMD",
            "LD_PRELOAD",
            "CONSENSUS_SIGNER_PRIVATE_KEY",
            "MALLOC_CONF",
        ] {
            let (ok, stderr) = run(args, &[(name, VALUE)]);
            assert!(!ok, "{args:?} with {name} was not refused");
            assert!(stderr.contains(name), "{args:?} with {name}: {stderr}");
            // The dynamic loader reports a preload it cannot open, value
            // included, before `main`; that line is not this binary's.
            let ours: String = stderr.lines().filter(|line| !line.contains("ld.so")).collect();
            assert!(!ours.contains(VALUE), "{args:?} with {name} printed its value: {stderr}");
            assert!(!datadir.exists(), "{args:?} with {name} created the datadir");
        }
        // A forbidden flag is refused the same way, before the datadir.
        let mut with_flag = args.clone();
        with_flag.extend(["--http.api", "eth,debug"]);
        let (ok, stderr) = run(&with_flag, &[]);
        assert!(!ok && stderr.contains("--http.api"), "{with_flag:?}: {stderr}");
        assert!(!datadir.exists(), "{with_flag:?} created the datadir");
    }
    // The allowlisted values pass the gate: `init` initialises the datadir.
    let (ok, stderr) = run(
        &commands[0],
        &[("N42_SYNC_ANCHOR", "enforce"), ("N42_SETTLEMENT_TAGS", "split"), ("TWIG_NO_SIMD", "1"), ("RUST_LOG", "warn")],
    );
    assert!(ok, "init with the allowlist: {stderr}");
    assert!(datadir.exists(), "init with the allowlist wrote no datadir");
}

/// A datadir whose import did not finish, or was refused, starts nothing:
/// the node stops before it writes a genesis there.
#[test]
fn the_node_refuses_a_datadir_whose_import_did_not_end_well() {
    let genesis = genesis();
    for (file, text, want) in [("IMPORT-STATE", "unfinished\n", "did not finish"), ("INIT-REFUSED", "why\n", "was refused")] {
        let dir = tempfile::tempdir().expect("temp dir");
        let datadir = dir.path().join("datadir");
        std::fs::create_dir_all(datadir.join("qmdb")).expect("qmdb dir");
        std::fs::write(datadir.join("qmdb").join(file), text).expect("sign");
        let (genesis, datadir_str) = (genesis.to_str().expect("utf-8"), datadir.to_str().expect("utf-8"));
        let ports = ["--authrpc.port", "0", "--port", "0", "--disable-discovery"];
        let args = [&["node", "--chain", genesis, "--datadir", datadir_str], &ports[..]].concat();
        let output =
            Command::new(env!("CARGO_BIN_EXE_n42")).args(args).env_clear().env("HOME", datadir_str).output().expect("n42 runs");
        let said = String::from_utf8_lossy(&[output.stdout, output.stderr].concat()).into_owned();
        assert!(!output.status.success() && said.contains(want) && said.contains("new empty directory"), "{file}: {said}");
        let written = std::fs::read_dir(datadir.join("static_files")).map_or(0, Iterator::count);
        assert_eq!(written, 0, "{file}: a genesis was written");
    }
}

/// Moving the head back on a forkchoice update belongs to the `reth` program: refused on every chain.
#[test]
fn node_refuses_the_flag_that_moves_the_head_back() {
    let dir = tempfile::tempdir().expect("temp dir");
    let datadir = dir.path().join("datadir");
    let devnet = concat!(env!("CARGO_MANIFEST_DIR"), "/../../crates/chainspec/res/genesis/n42_devnet.json");
    for chain in [devnet, genesis().to_str().expect("utf-8")] {
        let flag = "--engine.allow-unwind-canonical-header";
        let (ok, stderr) = run(&["node", "--chain", chain, "--datadir", datadir.to_str().expect("utf-8"), flag], &[]);
        assert!(!ok && stderr.contains(flag), "{chain}: {stderr}");
        assert!(!datadir.exists(), "{chain}: created the datadir");
    }
}

/// No command makes a datadir for an Ethereum network.
#[test]
fn ethereum_networks_are_refused() {
    let dir = tempfile::tempdir().expect("temp dir");
    let datadir = dir.path().join("datadir");
    let datadir_str = datadir.to_str().expect("utf-8");
    for command in [&["init"][..], &["node"], &["import", "blocks.rlp"], &["import-era"], &["download"], &["prune"]] {
        let (ok, stderr) = run(&[command, &["--chain", "mainnet", "--datadir", datadir_str]].concat(), &[]);
        assert!(!ok && stderr.contains("is an Ethereum network"), "{command:?}: {stderr}");
        assert!(!datadir.exists(), "{command:?} created the datadir");
    }
}
