// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! `n42-init-snapshot init` compares what a bundle's manifest says with what
//! its files hold: on gov5's CP1 bundle (vector v3), and on directories of
//! cases shared between clients.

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
        ("one too low", |m| m["qmdb_next_slot"] = 41.into(), &["qmdb_next_slot is 41", "have 42"]),
        ("one too high", |m| m["qmdb_next_slot"] = 43.into(), &["qmdb_next_slot is 43", "have 42"]),
        ("a string", |m| m["qmdb_next_slot"] = "42".into(), &["qmdb_next_slot is \"42\"", "have 42"]),
        ("null", |m| m["qmdb_next_slot"] = serde_json::Value::Null, &["qmdb_next_slot is null", "have 42"]),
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

/// The root, depth and anchor fields are what the bundle's headers and
/// certificate say; refused by name before the datadir is opened.
#[test]
fn the_manifests_anchor_fields_must_be_the_files() {
    let other = "0x0101010101010101010101010101010101010101010101010101010101010101";
    for field in
        ["deferred_depth", "anchor_qc_view", "anchor_block_number", "anchor_lowest_header", "anchor_block_hash", "post_state_root"]
    {
        let scratch = tempfile::tempdir().unwrap();
        let mut text = String::new();
        write_bundle(scratch.path(), |m| {
            let (given, found) = match m[field].as_u64() {
                Some(number) => ((number + 1).into(), number.to_string()),
                None => (serde_json::json!(other), m[field].as_str().unwrap().to_owned()),
            };
            text = format!("{field} is {}, the bundle's files have {found}", given.as_str().unwrap_or(&given.to_string()));
            m[field] = given;
        });
        let datadir = scratch.path().join("datadir");
        let (ok, out) = run("init", &scratch.path().join("genesis.json"), &datadir, &[("--bundle", &scratch.path().join("bundle"))]);
        assert!(!ok && out.contains(&text), "{text}: {out}");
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

/// The append-position cases, and whether each is imported.
const APPEND_POSITION: [(&str, bool); 11] = [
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

/// The manifest-field and storage-row cases, and whether each is imported.
const IMPORT_FIELDS: [(&str, bool); 18] = [
    ("good", true),
    ("slot-missing-other-twice-short", false),
    ("slot-missing-other-twice-full", false),
    ("slot-twice-other-value-right-first-full", false),
    ("slot-twice-other-value-right-first-short", false),
    ("slot-twice-other-value-right-last-full", false),
    ("slot-twice-other-value-right-last-short", false),
    ("slot-twice-same-value-full", false),
    ("slot-twice-same-value-short", false),
    ("accounts-one-too-high", false),
    ("storage-slots-one-too-high", false),
    ("qmdb-live-leaves-one-too-high", false),
    ("post-state-root-other", false),
    ("deferred-depth-two", false),
    ("anchor-qc-view-one-too-high", false),
    ("anchor-block-number-one-too-high", false),
    ("anchor-block-hash-other", false),
    ("anchor-lowest-header-one-too-high", false),
];

const BUNDLE_2: [(&str, bool); 52] = [
    ("good", true),
    ("next-block-missing", false),
    ("next-block-is-block-p", false),
    ("next-block-one-transaction-short", false),
    ("codes-missing", false),
    ("codes-one-missing", false),
    ("codes-one-too-many", false),
    ("codes-empty-code", false),
    ("codes-wrong-order", false),
    ("codes-one-twice", false),
    ("codes-cut-short", false),
    ("codes-length-one-too-low", false),
    ("codes-length-huge", false),
    ("codes-other-than-state-jsonl", false),
    ("next-state-root-missing", false),
    ("next-state-root-malformed", false),
    ("accounts-missing", false),
    ("storage-slots-missing", false),
    ("qmdb-live-leaves-missing", false),
    ("qmdb-next-slot-missing", false),
    ("post-state-root-missing", false),
    ("deferred-depth-missing", false),
    ("anchor-qc-view-missing", false),
    ("anchor-block-number-missing", false),
    ("anchor-block-hash-missing", false),
    ("anchor-lowest-header-missing", false),
    ("empty-counts-complete-missing", false),
    ("empty-accounts-missing", false),
    ("empty-accounts-with-storage-missing", false),
    ("retained-empty-missing", false),
    ("root-label-missing", false),
    ("anchor-domain-missing", false),
    ("old-name-new-parts", true),
    ("new-name-old-parts", false),
    ("anchor-names-p-plus-2", false),
    ("pivot-is-block-1", false),
    ("state-empty-line", false),
    ("state-no-newline-at-end", false),
    ("state-unknown-key", false),
    ("state-secret-key", false),
    ("state-balance-twice", false),
    ("state-slot-value-short", false),
    ("manifest-name-twice", false),
    ("manifest-file-name-twice", false),
    ("manifest-one-file-more", false),
    ("block-missing", false),
    ("block-one-transaction-short", false),
    ("block-with-fifth-item", false),
    ("empty-account-with-row", true),
    ("empty-accounts-one-too-low", false),
    ("retained-empty-one-too-high", false),
    ("empty-account-with-row-and-slot", true),
];

/// Every case of the directory the variable `var` names, through
/// `init --bundle`; `wants` are the texts one of which must be in a refusal.
/// A directory, case or file that is missing, or a file with another sha256
/// than the index says, fails the test.
fn run_cases(var: &str, expected: &[(&str, bool)], wants: impl Fn(&serde_json::Value) -> Vec<String>) {
    let root = PathBuf::from(std::env::var_os(var).unwrap_or_else(|| panic!("{var}")));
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
    assert_eq!(listed, expected.iter().copied().collect());
    assert_eq!(cases.len(), expected.len());

    let mut wrong = Vec::new();
    for case in cases {
        let (name, accept) = (case["name"].as_str().unwrap(), case["expected"] == "accept");
        let dir = tempfile::tempdir().unwrap();
        let genesis = dir.path().join("genesis.json");
        // A case may name a genesis of its own.
        let own = if case["genesis"].is_object() { &case["genesis"] } else { &index["genesis"] };
        std::fs::write(&genesis, read(own["file"].as_str().unwrap_or("genesis.json"), &own["sha256"])).unwrap();
        for file in case["files"].as_array().unwrap() {
            let path = file["file"].as_str().or_else(|| file["path"].as_str()).unwrap();
            assert!(path.starts_with(&format!("{name}/")) && !path.contains(".."), "{path}");
            std::fs::create_dir_all(dir.path().join(path).parent().unwrap()).unwrap();
            std::fs::write(dir.path().join(path), read(path, &file["sha256"])).unwrap();
        }
        let datadir = dir.path().join("datadir");
        let (ok, out) = run("init", &genesis, &datadir, &[("--bundle", &dir.path().join(name))]);
        println!("{name}: {}{}", if ok { "accepted" } else { "refused" }, if datadir.exists() { "" } else { ", no datadir" });
        if ok != accept {
            wrong.push(name);
            continue;
        }
        if accept {
            // The state it wrote stands at the same position when opened again.
            let exported = dir.path().join("exported");
            let (ok, out) = run("export", &genesis, &datadir, &[("--bundle", &exported)]);
            assert!(ok, "{name}: {out}");
            let (there, back) = (file_next_slot(&dir.path().join(name).join("qmdb.bin")), file_next_slot(&exported.join("qmdb.bin")));
            assert_eq!(back, case["true_next_slot"].as_u64().unwrap_or(there), "{name}");
        } else {
            let wants = wants(case);
            let error = out.lines().find(|line| line.starts_with("Error:")).unwrap_or(&out);
            println!("    {error}");
            // Refused for what the case is about, and nothing to start from:
            // no datadir, or one that says it was refused and holds no forest.
            let qmdb = datadir.join("qmdb");
            let unusable = !datadir.exists() || (qmdb.join("INIT-REFUSED").exists() && !qmdb.join("entries.log").exists());
            if !wants.iter().any(|want| out.contains(want)) || !unusable {
                println!("{name}: none of {wants:?}, or something to start from: {out}");
                wrong.push(name);
            }
        }
    }
    assert!(wrong.is_empty(), "not as expected: {wrong:?}");
}

#[test]
#[ignore = "needs APPEND_POSITION_VECTORS, a directory with vectors.json"]
fn the_append_position_cases_come_out_as_expected() {
    run_cases("APPEND_POSITION_VECTORS", &APPEND_POSITION, |case| {
        // A position without a record is refused by the file's own slot log.
        let wants: &[&str] =
            if case["rule"] == 1 { &["all-zero leaf hash"] } else { &["qmdb_next_slot", "slot log is not contiguous"] };
        wants.iter().map(ToString::to_string).collect()
    });
}

#[test]
#[ignore = "needs IMPORT_FIELDS_VECTORS, a directory with vectors.json"]
fn the_import_field_cases_come_out_as_expected() {
    run_cases("IMPORT_FIELDS_VECTORS", &IMPORT_FIELDS, |case| match case["field"].as_str() {
        // The field, the manifest's value and the files'.
        Some(field) => {
            let text = |value: &serde_json::Value| value.as_str().map_or_else(|| value.to_string(), str::to_owned);
            vec![format!("bundle manifest: {field} is {}, the bundle's files have {}", text(&case["given_value"]), text(&case["true_value"]))]
        }
        None => vec!["storage slot".to_owned()],
    });
}

#[test]
#[ignore = "needs BUNDLE_2_VECTORS, a directory with vectors.json"]
fn the_second_bundle_format_cases_come_out_as_expected() {
    run_cases("BUNDLE_2_VECTORS", &BUNDLE_2, |case| {
        let name = case["name"].as_str().unwrap();
        let field = name.strip_suffix("-missing").map(|field| field.replace('-', "_"));
        case["rule"]
            .as_array()
            .unwrap()
            .iter()
            .flat_map(|rule| match rule.as_u64().unwrap() {
                1 => vec!["next-block.rlp".to_owned()],
                2 => vec!["codes.bin".to_owned()],
                3 => vec!["next_state_root".to_owned()],
                4 => field.iter().cloned().collect(),
                6 => vec!["must be block 2 or later".to_owned(), "names block 8".to_owned()],
                7 => vec!["account line".to_owned(), "no newline".to_owned()],
                8 => vec!["stands twice".to_owned(), "is no file of".to_owned()],
                9 => vec!["block.rlp".to_owned()],
                10 => vec!["empty_accounts is".to_owned(), "retained_empty is".to_owned()],
                other => panic!("rule {other}"),
            })
            .collect()
    });
}
