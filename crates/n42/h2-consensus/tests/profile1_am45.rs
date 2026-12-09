// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! AM45's shared vectors (`testdata/profile1/AM45`, written by its
//! independent `gen_vectors.py`), a historical contract since AM46 replaced
//! AM45 item 1's base lift (`base_eff = max(base, ceil(3I/2))`) with
//! `base_eff = base`. No function computes AM45's derivation any more, so
//! its rows are checked against AM46's (`profile1_effective_timeouts_ms`):
//! equal wherever AM45 did not lift the base, and `(base, max(max, 5 base))`
//! everywhere. The back-off rows state their effective values explicitly
//! and still hold on the `Pacemaker` (AM45 item 2 stands under AM46).

use alloy_primitives::hex;
use n42_h2_consensus::{profile1_effective_timeouts_ms, Pacemaker};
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
fn am45_rows_under_the_am46_derivation() {
    let v = vector();
    let (mut seen, mut unlifted) = (0, 0);
    for row in rows(&v, "gov5Cases").iter().chain(rows(&v, "cases")) {
        let (interval, base, max) =
            (number(&row["blockIntervalMs"]), number(&row["baseTimeoutMs"]), number(&row["maxTimeoutMs"]));
        let am45 = (number(&row["effectiveBaseMs"]), number(&row["effectiveMaxMs"]));
        let am46 = profile1_effective_timeouts_ms(base, max, interval);
        let five_base = u64::try_from(5 * u128::from(base)).unwrap_or(u64::MAX);
        assert_eq!(am46, (base, max.max(five_base)), "AM46 item 3: {row}");
        if am45.0 == base {
            assert_eq!(am46, am45, "no base lift under AM45, so AM46 agrees: {row}");
            unlifted += 1;
        }
        seen += 1;
    }
    assert_eq!(rows(&v, "gov5Cases").len(), 8, "gov5's eight cases");
    assert!(seen >= 20, "{seen} cases");
    assert!(unlifted > 0 && unlifted < seen, "{unlifted} of {seen} rows unlifted");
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
        // AM45: back-off rows are normative only for armable timers (up to
        // one day); `base-saturates-5x` is derivation-only, and the pacemaker
        // (which arms now + base at construction) is not built for it.
        if max_eff > 86_400_000 {
            continue;
        }
        let pacemaker = Pacemaker::with_committee_size(base_eff, max_eff, n);
        let got: Vec<u64> = (0..11).map(|c| pacemaker.timeout_duration(c).as_millis() as u64).collect();
        assert_eq!(got, want, "{row}");
        on_pacemaker += 1;
    }
    assert!(on_pacemaker >= 4, "{on_pacemaker} back-off rows on the pacemaker");
}
