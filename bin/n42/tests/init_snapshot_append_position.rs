// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! `n42-init-snapshot init` compares the append position of the snapshot it
//! imports with the manifest's `qmdb_next_slot`: on gov5's CP1 bundle (vector
//! v3), and on a directory of cases shared between clients. The manifest's
//! `anchor_qc_view` is compared with the certificate's in the same way.

#![allow(missing_docs, unused_crate_dependencies)]

use alloy_primitives::hex;
use sha2::Digest as _;
use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
    process::Command,
};

const VECTOR: &str = "../../crates/n42/h2-net/tests/testdata/cp1_next_block_vector_v3.json";

/// gov5's genesis and bundle under `dir`; `manifest` edits bundle.json.
fn write_bundle(dir: &Path, manifest: impl FnOnce(&mut serde_json::Value)) {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(VECTOR);
    let vector: serde_json::Value = serde_json::from_slice(&std::fs::read(path).expect("vector")).expect("json");
    std::fs::write(dir.join("genesis.json"), serde_json::to_vec(&vector["genesis"]).unwrap()).unwrap();
    let bundle = dir.join("bundle");
    std::fs::create_dir_all(&bundle).unwrap();
    for (name, bytes) in vector["bundle_files_hex"].as_object().unwrap() {
        std::fs::write(bundle.join(name), hex::decode(bytes.as_str().unwrap()).unwrap()).unwrap();
    }
    let path = bundle.join("bundle.json");
    let mut json = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    manifest(&mut json);
    std::fs::write(path, serde_json::to_vec_pretty(&json).unwrap()).unwrap();
}

/// `n42-init-snapshot <command>` on `genesis` and `datadir`: success, and
/// stdout + stderr.
fn run(command: &str, genesis: &Path, datadir: &Path, args: &[(&str, &Path)]) -> (bool, String) {
    let mut process = Command::new(env!("CARGO_BIN_EXE_n42-init-snapshot"));
    process.arg(command).arg("--chain").arg(genesis).arg("--datadir").arg(datadir).args(["--db.max-size", "4GB"]);
    for (flag, path) in args {
        process.arg(flag).arg(path);
    }
    // No N42_* knob of the caller's, but the caller's directories.
    let kept = ["HOME", "TMPDIR", "XDG_CACHE_HOME"].into_iter().filter_map(|name| Some((name, std::env::var_os(name)?)));
    let output = process.env_clear().envs(kept).output().expect("n42-init-snapshot runs");
    let text = format!("{}{}", String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr));
    (output.status.success(), text)
}

/// The append position a portable snapshot's header names.
fn file_next_slot(path: &Path) -> u64 {
    let bytes = std::fs::read(path).unwrap();
    u64::from_le_bytes(bytes[120..128].try_into().unwrap())
}

#[test]
fn the_manifests_append_position_must_be_the_snapshots() {
    type Edit = fn(&mut serde_json::Value);
    let cases: [(&str, Edit, &[&str]); 5] = [
        ("one too low", |m| m["qmdb_next_slot"] = 41.into(), &["qmdb_next_slot is 41", "position is 42"]),
        ("one too high", |m| m["qmdb_next_slot"] = 43.into(), &["qmdb_next_slot is 43", "position is 42"]),
        ("a string", |m| m["qmdb_next_slot"] = "42".into(), &["qmdb_next_slot is \"42\"", "position is 42"]),
        ("null", |m| m["qmdb_next_slot"] = serde_json::Value::Null, &["qmdb_next_slot is null", "position is 42"]),
        (
            "missing",
            |m| {
                m.as_object_mut().unwrap().remove("qmdb_next_slot").expect("gov5 writes it");
            },
            &["no \"qmdb_next_slot\"", "position is 42"],
        ),
    ];
    for (case, edit, words) in cases {
        let dir = tempfile::tempdir().unwrap();
        write_bundle(dir.path(), edit);
        let datadir = dir.path().join("datadir");
        let bundle = dir.path().join("bundle");
        let (ok, out) = run("init", &dir.path().join("genesis.json"), &datadir, &[("--bundle", &bundle)]);
        assert!(!ok, "{case}: {out}");
        for word in words {
            assert!(out.contains(word), "{case}: no {word:?} in {out}");
        }
        assert!(!datadir.exists(), "{case}: the datadir was opened");
        // The same directory takes the bundle once its manifest is right.
        write_bundle(dir.path(), |_| {});
        let (ok, out) = run("init", &dir.path().join("genesis.json"), &datadir, &[("--bundle", &bundle)]);
        assert!(ok, "{case}: {out}");
        assert!(out.contains("append position: 42, as the bundle manifest says"), "{case}: {out}");
    }
}

/// `anchor_qc_view` is the view of the bundle's own certificate.
#[test]
fn the_manifests_anchor_view_must_be_the_certificates() {
    for off in [-1_i64, 1] {
        let scratch = tempfile::tempdir().unwrap();
        let mut view = 0;
        write_bundle(scratch.path(), |m| {
            view = m["anchor_qc_view"].as_i64().unwrap();
            m["anchor_qc_view"] = (view + off).into();
        });
        let datadir = scratch.path().join("datadir");
        let (ok, out) = run("init", &scratch.path().join("genesis.json"), &datadir, &[("--bundle", &scratch.path().join("bundle"))]);
        let text = format!("anchor_qc_view is {}, the payload's CommitQC is of view {view}", view + off);
        assert!(!ok && out.contains(&text), "{out}");
        assert!(!datadir.exists(), "the datadir was opened");
    }
}

#[test]
fn a_bare_snapshot_file_prints_its_append_position() {
    let dir = tempfile::tempdir().unwrap();
    write_bundle(dir.path(), |_| {});
    let bundle = dir.path().join("bundle");
    // The bundle's files as separate options: the CommitQC and the headers
    // below the head come out of `commit-qc.bin`.
    let (qc, headers) =
        n42::snapshot_bundle::decode_commit_qc_payload(&std::fs::read(bundle.join("commit-qc.bin")).unwrap()).unwrap();
    let next = std::fs::read(bundle.join("next-header.rlp")).unwrap();
    let next = <n42_header::N42Header as alloy_rlp::Decodable>::decode(&mut next.as_slice()).unwrap();
    let ancestors: String = headers
        .iter()
        .filter(|header| header.number + 1 < next.number)
        .map(|header| {
            let mut rlp = Vec::new();
            alloy_rlp::Encodable::encode(header, &mut rlp);
            format!("{}\n", hex::encode(rlp))
        })
        .collect();
    let (qc_path, ancestors_path) = (dir.path().join("qc.hex"), dir.path().join("ancestors.hex"));
    std::fs::write(&qc_path, hex::encode(qc)).unwrap();
    std::fs::write(&ancestors_path, ancestors).unwrap();
    let (ok, out) = run(
        "init",
        &dir.path().join("genesis.json"),
        &dir.path().join("datadir"),
        &[
            ("--state", &bundle.join("state.jsonl")),
            ("--header", &bundle.join("state.jsonl.header.rlp")),
            ("--qmdb", &bundle.join("qmdb.bin")),
            ("--anchor", &bundle.join("next-header.rlp")),
            ("--commit-qc", &qc_path),
            ("--ancestors", &ancestors_path),
        ],
    );
    assert!(ok, "{out}");
    assert!(out.contains("append position: 42; no bundle manifest, so nothing to compare it with"), "{out}");
}

/// What every case of the shared directory must come to.
const CASES: [(&str, bool); 11] = [
    ("good", true),
    ("partial-dead-last-twig", true),
    ("full-dead-last-twig", true),
    ("zero-leaf-in-middle", false),
    ("zero-leaf-at-end-field-agrees", false),
    ("zero-leaf-at-end-field-true", false),
    ("next-slot-one-too-high-no-record", false),
    ("hollow-last-twig-claims-full", false),
    ("field-missing", false),
    ("field-one-too-low", false),
    ("field-one-too-high", false),
];

/// Every case of the directory `APPEND_POSITION_VECTORS` names, through
/// `init --bundle`. A directory, case or file that is missing, or a file with
/// another sha256 than the index says, fails the test.
#[test]
#[ignore = "needs APPEND_POSITION_VECTORS, a directory with vectors.json"]
fn the_shared_cases_come_out_as_expected() {
    let root = PathBuf::from(std::env::var_os("APPEND_POSITION_VECTORS").expect("APPEND_POSITION_VECTORS"));
    let read = |name: &str, sha256: &serde_json::Value| {
        let bytes = std::fs::read(root.join(name)).unwrap_or_else(|err| panic!("{name}: {err}"));
        assert_eq!(format!("0x{}", hex::encode(sha2::Sha256::digest(&bytes))), sha256.as_str().unwrap(), "{name}");
        bytes
    };
    let index: serde_json::Value =
        serde_json::from_slice(&std::fs::read(root.join("vectors.json")).expect("vectors.json")).expect("json");
    let cases = index["cases"].as_array().expect("cases");
    let listed: BTreeSet<(&str, bool)> = cases
        .iter()
        .map(|case| {
            let accept = match case["expected"].as_str() {
                Some("accept") => true,
                Some("refuse") => false,
                other => panic!("expected is {other:?}"),
            };
            (case["name"].as_str().unwrap(), accept)
        })
        .collect();
    assert_eq!(listed, BTreeSet::from(CASES));
    assert_eq!(cases.len(), CASES.len());

    let mut wrong = Vec::new();
    for case in cases {
        let (name, accept) = (case["name"].as_str().unwrap(), case["expected"] == "accept");
        let dir = tempfile::tempdir().unwrap();
        let genesis = dir.path().join("genesis.json");
        std::fs::write(&genesis, read("genesis.json", &index["genesis"]["sha256"])).unwrap();
        for file in case["files"].as_array().unwrap() {
            let path = file["file"].as_str().unwrap();
            assert!(path.starts_with(&format!("{name}/")) && !path.contains(".."), "{path}");
            std::fs::create_dir_all(dir.path().join(path).parent().unwrap()).unwrap();
            std::fs::write(dir.path().join(path), read(path, &file["sha256"])).unwrap();
        }
        let datadir = dir.path().join("datadir");
        let (ok, out) = run("init", &genesis, &datadir, &[("--bundle", &dir.path().join(name))]);
        println!("{name}: {}", if ok { "accepted" } else { "refused" });
        if ok != accept {
            wrong.push(name);
            continue;
        }
        if accept {
            // The state it wrote stands at the same position when opened again.
            let exported = dir.path().join("exported");
            let (ok, out) = run("export", &genesis, &datadir, &[("--bundle", &exported)]);
            assert!(ok, "{name}: {out}");
            assert_eq!(file_next_slot(&exported.join("qmdb.bin")), case["true_next_slot"].as_u64().unwrap(), "{name}");
        } else {
            // Refused for what the case is about (a position without a record
            // already by the file's own slot log), before the datadir is opened.
            let words: &[&str] =
                if case["rule"] == 1 { &["all-zero leaf hash"] } else { &["qmdb_next_slot", "slot log is not contiguous"] };
            if !words.iter().any(|word| out.contains(word)) || datadir.exists() {
                println!("{name}: none of {words:?}, or the datadir was opened: {out}");
                wrong.push(name);
            }
        }
    }
    assert!(wrong.is_empty(), "not as expected: {wrong:?}");
}
