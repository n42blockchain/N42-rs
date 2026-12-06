// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! AM45's shared vectors (`testdata/profile1/AM45`, written by its
//! independent `gen_vectors.py`) against this node's derivation
//! (`profile1_effective_timeouts_ms`), its back-off (`Pacemaker` built with
//! the effective values) and its start line.

use alloy_primitives::hex;
use n42_h2_consensus::{profile1_effective_timeouts_ms, profile1_timer_line, Pacemaker};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

fn dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/profile1/AM45")
}

/// `vectors.json`, after every file `SHA256SUMS` names matches its line.
fn vector() -> Value {
    let sums = std::fs::read_to_string(dir().join("SHA256SUMS")).expect("SHA256SUMS");
    let mut checked = Vec::new();
    for line in sums.lines().filter(|l| !l.trim().is_empty()) {
        let (sum, name) = line.split_once("  ").expect("`<sha256>  <file>`");
        let raw = std::fs::read(dir().join(name)).expect(name);
        assert_eq!(hex::encode(Sha256::digest(&raw)), sum, "{name} does not match SHA256SUMS");
        checked.push(name.to_string());
    }
    assert!(checked.iter().any(|n| n == "vectors.json"), "SHA256SUMS names vectors.json: {checked:?}");
    serde_json::from_slice(&std::fs::read(dir().join("vectors.json")).expect("vectors.json")).expect("json")
}

fn number(value: &Value) -> u64 {
    value.as_u64().unwrap_or_else(|| panic!("a u64: {value}"))
}

fn rows<'a>(v: &'a Value, key: &str) -> &'a [Value] {
    v[key].as_array().unwrap_or_else(|| panic!("{key}")).as_slice()
}

#[test]
fn effective_values_match_the_vectors() {
    let v = vector();
    let mut seen = 0;
    for row in rows(&v, "gov5Cases").iter().chain(rows(&v, "cases")) {
        let (interval, base, max) =
            (number(&row["blockIntervalMs"]), number(&row["baseTimeoutMs"]), number(&row["maxTimeoutMs"]));
        let want = (number(&row["effectiveBaseMs"]), number(&row["effectiveMaxMs"]));
        assert_eq!(profile1_effective_timeouts_ms(base, max, interval), want, "{row}");
        seen += 1;
    }
    assert_eq!(rows(&v, "gov5Cases").len(), 8, "gov5's eight cases");
    assert!(seen >= 20, "{seen} cases");
}

#[test]
fn backoff_matches_the_vectors() {
    let v = vector();
    let mut on_pacemaker = 0;
    for row in rows(&v, "backoff") {
        let n = number(&row["n"]) as usize;
        let (base_eff, max_eff) = (number(&row["effectiveBaseMs"]), number(&row["effectiveMaxMs"]));
        assert_eq!(u64::from(Pacemaker::backoff_group_size(n)), number(&row["g"]), "{row}");
        let want: Vec<u64> = rows(row, "timeoutMsByC").iter().map(number).collect();
        assert_eq!(want.len(), 11, "c = 0..10");
        // The pacemaker arms a deadline of now + base at construction, which
        // a base near u64::MAX ms would overflow: those rows check the vector
        // against itself only through the derivation above.
        if base_eff > 1 << 40 {
            continue;
        }
        let pacemaker = Pacemaker::with_committee_size(base_eff, max_eff, n);
        let got: Vec<u64> = (0..11).map(|c| pacemaker.timeout_duration(c).as_millis() as u64).collect();
        assert_eq!(got, want, "{row}");
        on_pacemaker += 1;
    }
    assert!(on_pacemaker >= 4, "{on_pacemaker} back-off rows on the pacemaker");
}

/// AM45 item 5, byte for byte, at chain 94's values.
#[test]
fn the_start_line_is_the_agreed_text() {
    assert_eq!(
        profile1_timer_line(8_000, 6_000, 30_000),
        "profile-1 pacemaker timers: interval_ms=8000 base_ms=6000 max_ms=30000 effective_base_ms=12000 effective_max_ms=60000"
    );
}
