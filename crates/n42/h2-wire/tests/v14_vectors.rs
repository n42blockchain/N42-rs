// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! n42-rs's check of the v1.4 view-report vectors
//! (`testdata/v14_draft_vectors.json`, schema 5) against the reference
//! checker (`examples/v14_reference/mod.rs`), under the rule of
//! `docs/V14_SPEC_DRAFT.md` "What must match" (n42-90, 2026-12-01): the
//! outcome must match; a refusal must carry the right check id, which this
//! client maps from its own errors below; an accept must give the same
//! derived values. The reason text is informative and not compared.

#[allow(dead_code, unused_imports, unreachable_pub)]
#[path = "../examples/v14_reference/mod.rs"]
mod reference;

use reference::{B256, JcError, Refusal, Rules, TENURE_1, check_report, failing_checks, keys};
use serde_json::Value;
use std::collections::BTreeSet;

const VECTORS: &str = include_str!("../testdata/v14_draft_vectors.json");
const SPEC: &str = include_str!("../../../../docs/V14_SPEC_DRAFT.md");

/// n42-rs's mapping of its reference refusals to the draft's check ids.
fn check_id(refusal: &Refusal) -> &'static str {
    match refusal {
        Refusal::OverCap { .. } => "over_cap",
        Refusal::Truncated | Refusal::TrailingBytes => "body_length",
        Refusal::Version(_) => "version",
        Refusal::NotAMember => "non_member",
        Refusal::SignatureEncoding | Refusal::Signature => "signature",
        Refusal::UnknownKind(_) => "unknown_kind",
        Refusal::Kind1ChangesHash | Refusal::Kind4ChangesHash | Refusal::V4ChangesHash(_) => "changes_hash",
        Refusal::CertEncoding(_) => "cert_encoding",
        Refusal::QcAggregate => "qc_aggregate",
        Refusal::TcAggregate => "tc_aggregate",
        Refusal::TcHighQc => "tc_high_qc",
        Refusal::Jc(e) => match e {
            JcError::Truncated | JcError::TrailingBytes => "jc_length",
            JcError::NoGroup => "jc_no_group",
            JcError::EmptyGroup => "jc_empty_group",
            JcError::ViewsNotAscending => "jc_view_order",
            JcError::SignersNotAscending => "jc_signer_order",
            JcError::DuplicateSigner => "jc_duplicate",
            JcError::Count { .. } => "jc_count",
            JcError::SignerNotAMember => "jc_non_member",
            JcError::ViewZero => "jc_view_zero",
        },
        Refusal::JcAggregate => "jc_aggregate",
        Refusal::Bound { .. } => "bound",
    }
}

/// One of each refusal variant, so every id this client can produce is
/// checked against the spec's table.
fn every_refusal() -> Vec<Refusal> {
    let jc = [
        JcError::Truncated,
        JcError::TrailingBytes,
        JcError::NoGroup,
        JcError::EmptyGroup,
        JcError::ViewsNotAscending,
        JcError::SignersNotAscending,
        JcError::DuplicateSigner,
        JcError::Count {
            entries: 1,
            need: 2,
        },
        JcError::SignerNotAMember,
        JcError::ViewZero,
    ];
    let mut all = vec![
        Refusal::OverCap { len: 1, cap: 0 },
        Refusal::Truncated,
        Refusal::TrailingBytes,
        Refusal::Version(2),
        Refusal::NotAMember,
        Refusal::SignatureEncoding,
        Refusal::Signature,
        Refusal::UnknownKind(5),
        Refusal::Kind1ChangesHash,
        Refusal::Kind4ChangesHash,
        Refusal::V4ChangesHash(2),
        Refusal::CertEncoding(String::new()),
        Refusal::QcAggregate,
        Refusal::TcAggregate,
        Refusal::TcHighQc,
        Refusal::JcAggregate,
        Refusal::Bound {
            cert_view: 0,
            enter: 1,
            v_m: 2,
        },
    ];
    all.extend(jc.into_iter().map(Refusal::Jc));
    all
}

/// The ids of every table in the spec whose first column is "Check id".
fn spec_ids() -> BTreeSet<String> {
    let mut ids = BTreeSet::new();
    let mut in_table = false;
    for line in SPEC.lines() {
        if line.starts_with("| Check id |") {
            in_table = true;
            continue;
        }
        if !line.starts_with('|') {
            in_table = false;
            continue;
        }
        if !in_table || line.starts_with("|---") {
            continue;
        }
        let cell = line.split('|').nth(1).expect("first cell").trim();
        let id = cell.trim_matches('`');
        assert!(
            cell.starts_with('`') && cell.ends_with('`') && !id.is_empty(),
            "spec check-id row without an id: {line}"
        );
        assert!(
            ids.insert(id.to_string()),
            "id {id} listed twice in the spec"
        );
    }
    ids
}

/// The acceptable ids of a refuse entry's `check`: a string, or a sorted
/// array of at least two distinct ids.
fn check_set(name: &str, check: &Value) -> BTreeSet<String> {
    match check {
        Value::String(id) => BTreeSet::from([id.clone()]),
        Value::Array(ids) => {
            let list: Vec<String> = ids
                .iter()
                .map(|v| v.as_str().expect("id string").to_string())
                .collect();
            let set: BTreeSet<String> = list.iter().cloned().collect();
            assert!(set.len() >= 2, "{name}: an id set has at least two ids");
            assert_eq!(
                list,
                set.iter().cloned().collect::<Vec<_>>(),
                "{name}: sorted, unique"
            );
            set
        }
        other => panic!("{name}: check must be a string or an array, got {other}"),
    }
}

/// Every entry of the two view-report sections with its body, nonce and
/// rules: `(name, entry, body, nonce, rules)`.
fn view_report_entries(doc: &Value) -> Vec<(String, Value, Vec<u8>, B256, Rules)> {
    let hex =
        |v: &Value| hex::decode(v.as_str().expect("hex").trim_start_matches("0x")).expect("hex");
    let mut out = Vec::new();
    for (section, rules) in [
        ("item1_view_report", TENURE_1),
        (
            "item1_view_report_tenure8",
            Rules {
                tenure: doc["item1_view_report_tenure8"]["leader_tenure"]
                    .as_u64()
                    .expect("tenure"),
                epoch_length: doc["item1_view_report_tenure8"]["epoch_length"]
                    .as_u64()
                    .expect("epoch"),
            },
        ),
    ] {
        let sec = &doc[section];
        let nonce = B256::from_slice(&hex(&sec["nonce"]));
        let mut push = |name: String, e: &Value| {
            let nonce = e
                .get("checked_against_nonce")
                .map_or(nonce, |n| B256::from_slice(&hex(n)));
            out.push((name, e.clone(), hex(&e["response_body"]), nonce, rules));
        };
        for (name, e) in sec.as_object().expect("section") {
            if e.get("result").is_some() {
                push(format!("{section}.{name}"), e);
            }
        }
        for case in sec
            .get("responder")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            push(
                format!("{section}.responder.{}", case["case"]),
                &case["report"],
            );
        }
    }
    out
}

/// Every refuse entry is refused by the reference for the cause its `check`
/// names, and every accept gives the recorded values.
#[test]
fn every_view_report_entry_matches_outcome_and_check() {
    let doc: Value = serde_json::from_str(VECTORS).expect("vectors parse");
    assert_eq!(doc["schema"], "n42-v14-draft-vectors-5");
    let cap = doc["size_caps_4096_validators"]["response_body_cap"]
        .as_u64()
        .expect("cap") as usize;
    let keys = keys();
    let (mut accepts, mut refusals, mut sets) = (0, 0, 0);
    for (name, entry, body, nonce, rules) in view_report_entries(&doc) {
        let result = &entry["result"];
        let outcome = check_report(&keys, &body, nonce, cap, rules);
        if result["accept"].as_bool().expect("accept") {
            let (view, entered) = outcome.unwrap_or_else(|e| panic!("{name}: refused ({e})"));
            assert_eq!(
                Some(view),
                result["cert_view"].as_u64(),
                "{name}: cert_view"
            );
            if let Some(want) = result.get("enter") {
                assert_eq!(Some(entered), want.as_u64(), "{name}: enter");
            }
            assert!(
                result.get("check").is_none(),
                "{name}: an accept carries no check"
            );
            accepts += 1;
            continue;
        }
        let refusal = outcome.err().unwrap_or_else(|| panic!("{name}: accepted"));
        let check = result
            .get("check")
            .unwrap_or_else(|| panic!("{name}: no check id"));
        let allowed = check_set(&name, check);
        let id = check_id(&refusal);
        assert!(
            allowed.contains(id),
            "{name}: refused as {id} ({refusal}), the vector allows {allowed:?}"
        );
        // The set is exactly the checks the input fails.
        let failing: BTreeSet<String> = failing_checks(&keys, &body, nonce, cap, rules)
            .into_iter()
            .map(str::to_string)
            .collect();
        assert_eq!(allowed, failing, "{name}: check set");
        refusals += 1;
        sets += usize::from(allowed.len() > 1);
    }
    assert_eq!((accepts, refusals, sets), (12, 32, 4), "entry counts");
}

/// Every refuse entry anywhere in the file has a `check`, every id used is
/// in the spec's table, and so is every id this client maps to.
#[test]
fn every_check_id_is_in_the_spec_table() {
    let spec = spec_ids();
    assert!(
        spec.contains("bound") && spec.contains("jc_aggregate"),
        "spec table parsed"
    );
    for refusal in every_refusal() {
        let id = check_id(&refusal);
        assert!(
            spec.contains(id),
            "mapped id {id} is not in the spec's table"
        );
    }
    let doc: Value = serde_json::from_str(VECTORS).expect("vectors parse");
    let mut stack = vec![("$".to_string(), &doc)];
    let mut refusals = 0;
    while let Some((path, v)) = stack.pop() {
        match v {
            Value::Object(map) => {
                if map.get("accept") == Some(&Value::Bool(false)) {
                    let check = map
                        .get("check")
                        .unwrap_or_else(|| panic!("{path}: no check id"));
                    for id in check_set(&path, check) {
                        assert!(
                            spec.contains(&id),
                            "{path}: id {id} is not in the spec's table"
                        );
                    }
                    refusals += 1;
                }
                stack.extend(map.iter().map(|(k, v)| (format!("{path}.{k}"), v)));
            }
            Value::Array(items) => {
                stack.extend(
                    items
                        .iter()
                        .enumerate()
                        .map(|(i, v)| (format!("{path}[{i}]"), v)),
                );
            }
            _ => {}
        }
    }
    assert_eq!(refusals, 32, "refuse entries in the file");
}

/// The vectors of a TC's HighQC (`v14_vectors -- ruling57`): the outcome, the
/// check id and `enter` of every report, and what the two TCs differ in.
#[test]
fn the_vectors_of_a_tcs_high_qc() {
    let file = include_str!("../testdata/v14_ruling57_vectors.json");
    let digest = <sha2::Sha256 as sha2::Digest>::digest(file.as_bytes());
    assert_eq!(hex::encode(digest), "19218dbfcb95ffceacefbc01e82f080c132ce7781e7a5f6b0c0e1fb06203abc7", "the clients share this file");
    let doc: Value = serde_json::from_str(file).expect("vectors parse");
    assert_eq!(doc["schema"], "n42-v14-ruling57-vectors-1");
    let hex = |v: &Value| hex::decode(v.as_str().expect("hex").trim_start_matches("0x")).expect("hex");
    let rules = Rules {
        tenure: doc["leader_tenure"].as_u64().expect("tenure"),
        epoch_length: doc["epoch_length"].as_u64().expect("epoch"),
    };
    let (keys, nonce) = (keys(), B256::from_slice(&hex(&doc["nonce"])));
    let mut entries: Vec<(String, &Value)> =
        doc["requester"].as_object().expect("requester").iter().map(|(name, entry)| (name.clone(), entry)).collect();
    let responder = doc["responder"].as_array().expect("responder");
    entries.extend(responder.iter().map(|case| (case["case"].to_string(), &case["report"])));
    let (mut accepts, mut refusals) = (0, 0);
    for (name, entry) in entries {
        let (body, result) = (hex(&entry["response_body"]), &entry["result"]);
        match check_report(&keys, &body, nonce, 16_636, rules) {
            Ok((view, entered)) => {
                assert_eq!(result["accept"], true, "{name}");
                assert_eq!((result["cert_view"].as_u64(), result["enter"].as_u64()), (Some(view), Some(entered)), "{name}");
                accepts += 1;
            }
            Err(refusal) => {
                assert_eq!(result["accept"], false, "{name}: {refusal}");
                assert_eq!(result["check"], check_id(&refusal), "{name}");
                refusals += 1;
            }
        }
    }
    assert_eq!((accepts, refusals), (4, 3));
    let chosen = |case: &Value| (case["chosen"].as_u64(), case["chosen_by_view_after_timeout_alone"].as_u64());
    assert_eq!(chosen(&responder[0]), (Some(0), Some(0)));
    assert_eq!(chosen(&responder[1]), (Some(1), Some(0)), "the two orders differ");
}
