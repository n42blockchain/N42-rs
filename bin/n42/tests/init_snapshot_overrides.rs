// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! `n42-init-snapshot` refuses an exec-time environment outside the profile-1
//! allowlist (`crates/n42/qmdb-reth/src/profile1.rs` `refuse_env`) as `n42` does,
//! as soon as it knows the chain is profile 1, before any file is read or
//! any datadir opened (CP1, `docs/CP1_CHECKPOINT_START.md` section 8).

#![allow(missing_docs, unused_crate_dependencies)]

use std::{path::PathBuf, process::Command};

fn genesis() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../crates/n42/qmdb-reth/testdata/profile1/gov5/V1/genesis_8s.json")
}

/// Runs `n42-init-snapshot <args>` with only `vars` in its environment.
fn run(args: &[&str], vars: &[(&str, &str)]) -> (bool, String) {
    let mut command = Command::new(env!("CARGO_BIN_EXE_n42-init-snapshot"));
    command.args(args).env_clear();
    for (name, value) in vars {
        command.env(name, value);
    }
    let output = command.output().expect("n42-init-snapshot runs");
    (output.status.success(), String::from_utf8_lossy(&output.stderr).into_owned())
}

#[test]
fn init_export_and_anchor_refuse_a_forbidden_variable_on_profile_1() {
    let dir = tempfile::tempdir().expect("temp dir");
    let datadir = dir.path().join("datadir");
    let bundle = dir.path().join("bundle");
    let genesis = genesis();
    let (genesis, datadir, bundle) =
        (genesis.to_str().unwrap(), datadir.to_str().unwrap(), bundle.to_str().unwrap());
    let headers = dir.path().join("headers").display().to_string();
    let commands: [Vec<&str>; 3] = [
        vec!["init", "--chain", genesis, "--datadir", datadir, "--bundle", bundle],
        vec!["export", "--chain", genesis, "--datadir", datadir, "--bundle", bundle],
        vec!["anchor", "--chain", genesis, "--bundle", bundle, "--headers", &headers],
    ];
    for args in &commands {
        for (name, value) in [
            ("N42_BENCH_UNSAFE", "1"),
            ("RETH_DB_SYNC_MODE", "safe-no-sync"),
            ("N42_DEFERRED_DEPTH", "2"),
            // The allowlist: names no denylist ever held.
            ("N42_STATE_READ_QMDB", "1"),
            ("N42_PROFILE", "x22"),
            ("TWIG_NO_SIMD", "0"),
            ("MALLOC_CONF", "narenas:8,background_thread:true"),
        ] {
            let (ok, stderr) = run(args, &[(name, value)]);
            assert!(!ok, "{args:?} with {name}={value} was not refused");
            assert!(stderr.contains(name), "{args:?} with {name}: {stderr}");
            assert!(!stderr.contains(&format!("{name}={value}")), "{args:?} printed {name}'s value: {stderr}");
            assert!(!std::path::Path::new(datadir).exists(), "{args:?} opened the datadir");
        }
        // Without it the command gets past the check (and fails later, on
        // the missing bundle or datadir), naming no variable.
        let (ok, stderr) = run(args, &[]);
        assert!(!ok);
        assert!(!stderr.contains("N42_BENCH_UNSAFE") && !stderr.contains("profile 1 refuses"), "{args:?}: {stderr}");
        let _ = std::fs::remove_dir_all(datadir);
    }
}
