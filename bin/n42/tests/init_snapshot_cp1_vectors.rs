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
    init_with(dir, &[])
}

/// [`init`] with the validator's consensus datadir and more arguments.
fn init_member(dir: &Path, more: &[&str]) -> (bool, String) {
    let consensus = dir.join("consensus");
    init_with(dir, &[&["--consensus-datadir", consensus.to_str().unwrap()], more].concat())
}

fn init_with(dir: &Path, more: &[&str]) -> (bool, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_n42-init-snapshot"))
        .args(["init", "--chain"])
        .arg(dir.join("genesis.json"))
        .arg("--datadir")
        .arg(dir.join("datadir"))
        .args(["--db.max-size", "4GB", "--bundle"])
        .arg(dir.join("bundle"))
        .args(more)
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
        assert!(out.contains(&format!("bundle manifest: {key} is 1, the bundle's files have 0")), "{key}: {out}");
    }
}

const NEXT_BLOCK: &str = "next-block.rlp";
/// The validator's copy (`n42_h2_node::first_start::NEXT_BLOCK_FILE`).
const COPY: &str = "cp1-next-block.rlp";

/// Puts `body` in the place of the bundle's block after the pivot, or takes it
/// out, with the manifest to match.
fn replace_next_block(dir: &Path, body: Option<&[u8]>) {
    use sha2::Digest as _;
    let bundle = dir.join("bundle");
    let path = bundle.join("bundle.json");
    let mut manifest: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    let files = manifest["files_sha256"].as_object_mut().unwrap();
    match body {
        Some(body) => {
            std::fs::write(bundle.join(NEXT_BLOCK), body).unwrap();
            files.insert(NEXT_BLOCK.to_owned(), hex::encode(sha2::Sha256::digest(body)).into());
        }
        None => {
            std::fs::remove_file(bundle.join(NEXT_BLOCK)).unwrap();
            files.remove(NEXT_BLOCK).unwrap();
        }
    }
    std::fs::write(&path, serde_json::to_vec_pretty(&manifest).unwrap()).unwrap();
}

/// The body of the block after the pivot reaches the consensus datadir byte for
/// byte; a bundle without it is imported too, unless every member starts new.
#[test]
fn the_next_block_is_taken_and_needed_only_when_all_members_are_new() {
    let v3 = vector("cp1_next_block_vector_v3.json");
    let dir = tempfile::tempdir().unwrap();
    write_bundle(&v3, dir.path(), |_| {});
    let (ok, out) = init_member(dir.path(), &["--all-members-new"]);
    assert!(ok, "{out}");
    let copy = std::fs::read(dir.path().join("consensus").join(COPY)).unwrap();
    assert_eq!(copy, hex::decode(v3["bundle_files_hex"][NEXT_BLOCK].as_str().unwrap()).unwrap());

    let dir = tempfile::tempdir().unwrap();
    write_bundle(&v3, dir.path(), |_| {});
    replace_next_block(dir.path(), None);
    let (ok, out) = init_member(dir.path(), &["--all-members-new"]);
    assert!(!ok && out.contains("the bundle has no next-block.rlp, the body of block 5"), "{out}");
    assert!(!dir.path().join("consensus").exists() && !dir.path().join("datadir").exists(), "nothing was written");
    // A copy of an earlier import does not stay beside another bundle.
    std::fs::create_dir_all(dir.path().join("consensus")).unwrap();
    std::fs::write(dir.path().join("consensus").join(COPY), b"earlier").unwrap();
    let (ok, out) = init_member(dir.path(), &[]);
    assert!(ok, "{out}");
    assert!(dir.path().join("consensus/cp1-anchor-qc.bin").exists());
    assert!(!dir.path().join("consensus").join(COPY).exists());
}

/// A bundle whose `next-block.rlp` is not the block of its next header is
/// refused as a whole, before anything is written.
#[test]
fn a_next_block_that_does_not_fit_refuses_the_bundle() {
    use n42_h2_consensus::block_body::encode_block_rlp_raw;
    let v3 = vector("cp1_next_block_vector_v3.json");
    let file = |name: &str| hex::decode(v3["bundle_files_hex"][name].as_str().unwrap()).unwrap();
    let good = n42_h2_consensus::check_next_block(&file(NEXT_BLOCK), v3["block_hash"].as_str().unwrap().parse().unwrap(), true)
        .expect("the vector's own");
    assert!(good.transactions.len() > 1 && !good.rewards.is_empty());
    let zkproof = alloy_primitives::Bytes::from_static(b"x");
    let cases: Vec<(&str, Vec<u8>, &str)> = vec![
        ("another block", file("block.rlp"), "it holds block 4"),
        ("a transaction less", encode_block_rlp_raw(&good.header, &good.transactions[1..], &good.rewards, None), "transactions root"),
        ("no rewards", encode_block_rlp_raw(&good.header, &good.transactions, &[], None), "ewards"),
        ("a fifth item", encode_block_rlp_raw(&good.header, &good.transactions, &good.rewards, Some(&zkproof)), "bundle file next-block.rlp"),
        ("cut", file(NEXT_BLOCK)[..100].to_vec(), "bundle file next-block.rlp"),
    ];
    let refused = |what: &str, dir: &Path, why: &str| {
        let (ok, out) = init_member(dir, &[]);
        assert!(!ok && out.contains(why), "{what}: {out}");
        assert!(!dir.join("consensus").exists() && !dir.join("datadir").exists(), "{what}: nothing was written");
    };
    for (what, body, why) in cases {
        let dir = tempfile::tempdir().unwrap();
        write_bundle(&v3, dir.path(), |_| {});
        replace_next_block(dir.path(), Some(&body));
        refused(what, dir.path(), why);
    }
    // Listed and not there, there and not listed, and other bytes than listed.
    let dir = tempfile::tempdir().unwrap();
    write_bundle(&v3, dir.path(), |_| {});
    std::fs::remove_file(dir.path().join("bundle").join(NEXT_BLOCK)).unwrap();
    refused("listed only", dir.path(), NEXT_BLOCK);
    std::fs::write(dir.path().join("bundle").join(NEXT_BLOCK), file("block.rlp")).unwrap();
    refused("another sha256", dir.path(), "manifest says");
    replace_next_block(dir.path(), None);
    std::fs::write(dir.path().join("bundle").join(NEXT_BLOCK), file(NEXT_BLOCK)).unwrap();
    refused("not listed", dir.path(), "lists no sha256 for it");
}
