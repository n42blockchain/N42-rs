// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! `n42-init-snapshot init --bundle` on gov5's CP1 bundles: vector v2, whose
//! manifest predates the empty-account counters (not counted, accepted), and
//! vector v3 (gov5 feat/export-empty-account-count @ a3f845273), whose
//! manifest carries `empty_counts_complete: true` and the three counters,
//! all 0, which init compares (a tampered one is refused).

#![allow(missing_docs, unused_crate_dependencies)]

use alloy_primitives::hex;
use std::{path::Path, process::Command};

const TESTDATA: &str = "../../crates/n42/h2-net/tests/testdata";

fn vector(name: &str) -> serde_json::Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(TESTDATA).join(name);
    serde_json::from_slice(&std::fs::read(path).expect("vector")).expect("json")
}

/// The vector's genesis and bundle under `dir`; `manifest` edits bundle.json.
fn write_bundle(vector: &serde_json::Value, dir: &Path, mut manifest: impl FnMut(&mut serde_json::Value)) {
    std::fs::write(dir.join("genesis.json"), serde_json::to_vec(&vector["genesis"]).unwrap()).unwrap();
    let bundle = dir.join("bundle");
    std::fs::create_dir_all(&bundle).unwrap();
    for (name, bytes) in vector["bundle_files_hex"].as_object().unwrap() {
        let mut bytes = hex::decode(bytes.as_str().unwrap()).unwrap();
        if name == "bundle.json" {
            let mut json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            manifest(&mut json);
            bytes = serde_json::to_vec_pretty(&json).unwrap();
        }
        std::fs::write(bundle.join(name), bytes).unwrap();
    }
}

/// `init --bundle` on what [`write_bundle`] wrote: success and stdout + stderr.
fn init(dir: &Path) -> (bool, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_n42-init-snapshot"))
        .args(["init", "--chain"])
        .arg(dir.join("genesis.json"))
        .arg("--datadir")
        .arg(dir.join("datadir"))
        .args(["--db.max-size", "4GB", "--bundle"])
        .arg(dir.join("bundle"))
        .env_clear()
        .output()
        .expect("n42-init-snapshot runs");
    let text = format!("{}{}", String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr));
    (output.status.success(), text)
}

#[test]
fn v2_imports_with_its_empty_counts_not_counted() {
    let dir = tempfile::tempdir().unwrap();
    write_bundle(&vector("cp1_next_block_vector_v2.json"), dir.path(), |_| {});
    let (ok, out) = init(dir.path());
    assert!(ok, "{out}");
    assert!(out.contains("retained empty accounts: not counted by the exporter"), "{out}");
}

#[test]
fn v3_imports_with_its_empty_counts_compared() {
    let v3 = vector("cp1_next_block_vector_v3.json");
    let dir = tempfile::tempdir().unwrap();
    write_bundle(&v3, dir.path(), |manifest| {
        assert_eq!(manifest["empty_counts_complete"], serde_json::json!(true));
        for key in ["empty_accounts", "empty_accounts_with_storage", "retained_empty"] {
            assert_eq!(manifest[key], serde_json::json!(0), "{key}");
        }
    });
    let (ok, out) = init(dir.path());
    assert!(ok, "{out}");
    assert!(out.contains("bundle manifest: counts match (0 empty accounts, 0 with storage, 0 retained)"), "{out}");
    assert!(!out.contains("not counted by the exporter"), "{out}");

    // One counter off: refused, naming it.
    for key in ["empty_accounts", "empty_accounts_with_storage", "retained_empty"] {
        let dir = tempfile::tempdir().unwrap();
        write_bundle(&v3, dir.path(), |manifest| manifest[key] = serde_json::json!(1));
        let (ok, out) = init(dir.path());
        assert!(!ok, "{key}: {out}");
        assert!(out.contains(&format!("bundle manifest: {key} is 1, init counted 0")), "{key}: {out}");
    }
}
