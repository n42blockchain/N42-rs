// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! AM46's shared vectors (`testdata/profile1/AM46`, written by its
//! independent `gen_vectors.py`) against this node: the slot anchor
//! (`SlotGrid::view_timer_anchor_ms`), the effective timers
//! (`profile1_effective_timeouts_ms`), and the deadlines a `Pacemaker` on the
//! grid arms at view entry (`reset_anchored` with the count), on restart
//! (`reset_anchored` with count 0) and on the unanchored arms
//! (`reset_for_view` with count 0), read on an injected wall clock.
//!
//! The engine runs `AM46a` (the two anchored arms keep a margin `m(c)` after
//! the anchor, `max(entry + T, anchor + m(c))`), so its anchored deadlines
//! are checked against the `AM46a` values (`am46aDeadlineMs`, the `am46a`
//! section); AM46's `deadlineMs` stays in the file and is checked as
//! arithmetic only.

use alloy_primitives::hex;
use n42_h2_consensus::{
    profile1_effective_timeouts_ms, profile1_view_timer_deadline_ms, profile1_view_timer_margin_ms, Pacemaker, SlotGrid,
    WallClock,
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

fn dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/profile1/AM46")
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
    let raw = std::fs::read(dir().join("vectors.json")).expect("vectors.json");
    // The standard's SHA-256 of the vector.
    assert_eq!(hex::encode(Sha256::digest(&raw)), "a5c49ed582b0d98cefdd5c11a679050bc3894e17d30556b9d9fd2e9e7a64d8ad");
    serde_json::from_slice(&raw).expect("json")
}

fn number(value: &Value) -> u64 {
    value.as_u64().unwrap_or_else(|| panic!("a u64: {value}"))
}

/// Which side of `AM46a`'s `max` gives the deadline, as the vector names it.
fn term(by_entry: u64, by_anchor: u64) -> &'static str {
    match by_entry.cmp(&by_anchor) {
        std::cmp::Ordering::Greater => "entry+timeout",
        std::cmp::Ordering::Less => "anchor+margin",
        std::cmp::Ordering::Equal => "tie",
    }
}

fn rows<'a>(v: &'a Value, key: &str) -> &'a [Value] {
    v[key].as_array().unwrap_or_else(|| panic!("{key}")).as_slice()
}

/// The grid at `interval` (a struct literal, so `I = 0` is representable).
fn grid(v: &Value, interval: u64) -> SlotGrid {
    SlotGrid { genesis_time: number(&v["constants"]["genesisTime"]), interval_ms: interval }
}

/// `P` as the vector writes it: 0 is "the header is not held".
fn parent_time(row: &Value) -> Option<u64> {
    Some(number(&row["parentTime"])).filter(|p| *p != 0)
}

/// A pacemaker on the vector's constants, on `grid`, reading `now_ms`.
fn pacemaker(v: &Value, grid: SlotGrid, now_ms: u64) -> Pacemaker {
    let c = &v["constants"];
    let pm = pacemaker_with(grid, number(&c["effectiveBaseMs"]), number(&c["effectiveMaxMs"]), number(&c["n"]) as usize, now_ms);
    assert_eq!(u64::from(pm.backoff_group()), number(&c["g"]));
    pm
}

/// A pacemaker on `(base_eff, max_eff)` and `n` validators, on `grid`,
/// reading `now_ms`.
fn pacemaker_with(grid: SlotGrid, base_eff: u64, max_eff: u64, n: usize, now_ms: u64) -> Pacemaker {
    let mut pm = Pacemaker::with_committee_size(base_eff, max_eff, n);
    pm.set_wall_clock(WallClock::new(move || now_ms));
    // `from_interval_ms` gives no grid at I = 0: entry-armed, the rule's
    // `anchor = entry` (and `m = 0`).
    pm.set_slot_grid(SlotGrid::from_interval_ms(grid.genesis_time, grid.interval_ms));
    pm
}

#[test]
fn constants_are_the_am46_derivation() {
    let v = vector();
    let c = &v["constants"];
    let derived = profile1_effective_timeouts_ms(number(&c["baseTimeoutMs"]), number(&c["maxTimeoutMs"]), 8_000);
    assert_eq!(derived, (number(&c["effectiveBaseMs"]), number(&c["effectiveMaxMs"])));
    assert_eq!(u64::from(Pacemaker::backoff_group_size(number(&c["n"]) as usize)), number(&c["g"]));
}

#[test]
fn anchor_rows() {
    let v = vector();
    let rows = rows(&v, "anchorRows");
    assert_eq!(rows.len(), 17, "rows 1-15 of the ruling, row 16 and row 17 (M1)");
    for row in rows {
        let interval = number(&row["blockIntervalMs"]);
        let g = grid(&v, interval);
        let entry = number(&row["entryMs"]);
        let c = number(&row["c"]) as u32;
        if interval > 0 {
            assert_eq!(g.parent_slot(number(&row["parentTime"])), number(&row["parentSlot"]), "sP: {row}");
            assert_eq!(g.view_timer_guard_ms(), number(&row["deltaMs"]), "δ: {row}");
        }
        let anchor = g.view_timer_anchor_ms(parent_time(row), entry);
        assert_eq!(anchor, number(&row["anchorMs"]), "anchor: {row}");
        assert!(entry <= anchor && anchor <= entry + interval, "entry <= anchor <= entry + I: {row}");

        let mut pm = pacemaker(&v, g, entry);
        let timeout = number(&row["timeoutMs"]);
        assert_eq!(pm.timeout_duration(c).as_millis() as u64, timeout, "timeout(c): {row}");
        // AM46's deadline, kept in the file: arithmetic only.
        assert_eq!(anchor + timeout, number(&row["deadlineMs"]), "AM46 deadline: {row}");
        // AM46a: the margin and the engine's arm.
        let base_eff = number(&v["constants"]["effectiveBaseMs"]);
        let margin = profile1_view_timer_margin_ms(timeout, interval, base_eff);
        assert_eq!(margin, number(&row["am46aMarginMs"]), "AM46a margin: {row}");
        pm.reset_anchored(1, c, parent_time(row));
        assert_eq!(pm.armed_deadline_ms(), Some(number(&row["am46aDeadlineMs"])), "AM46a deadline: {row}");
        let term = term(entry + timeout, anchor + margin);
        assert_eq!(term, row["am46aTerm"].as_str().expect("am46aTerm"), "AM46a term: {row}");
    }
}

#[test]
fn derivation_rows() {
    let v = vector();
    let rows = rows(&v, "derivation");
    assert_eq!(rows.len(), 7);
    for row in rows {
        let (interval, base, max) =
            (number(&row["blockIntervalMs"]), number(&row["baseTimeoutMs"]), number(&row["maxTimeoutMs"]));
        let want = (number(&row["effectiveBaseMs"]), number(&row["effectiveMaxMs"]));
        assert_eq!(profile1_effective_timeouts_ms(base, max, interval), want, "{row}");
        // AM45's values are contrast only: they differ exactly where AM45
        // lifted the base.
        let am45 = (number(&row["am45EffectiveBaseMs"]), number(&row["am45EffectiveMaxMs"]));
        assert_eq!(am45 == want, am45.0 == base, "{row}");
    }
    assert_eq!(number(&rows[0]["effectiveBaseMs"]), 6_000, "chain 94");
}

#[test]
fn restart_rows() {
    let v = vector();
    let rows = rows(&v, "restart");
    assert_eq!(rows.len(), 4);
    for row in rows {
        let g = grid(&v, number(&row["blockIntervalMs"]));
        let restart = number(&row["restartMs"]);
        let anchor = g.view_timer_anchor_ms(parent_time(row), restart);
        assert_eq!(anchor, number(&row["anchorMs"]), "{row}");
        // AM46's restart deadline, kept in the file: `anchor + base_eff`,
        // arithmetic only (the engine runs AM46a, see `am46a_restart_rows`).
        let base_eff = number(&v["constants"]["effectiveBaseMs"]);
        assert_eq!(anchor + base_eff, number(&row["deadlineMs"]), "{row}");
        // Whatever `c` is, the engine's restart arm is count 0:
        // `max(now + base_eff, anchor + m(0))`.
        let mut pm = pacemaker(&v, g, restart);
        pm.reset_anchored(1, 0, parent_time(row));
        let margin = profile1_view_timer_margin_ms(base_eff, g.interval_ms, base_eff);
        assert_eq!(pm.armed_deadline_ms(), Some((restart + base_eff).max(anchor + margin)), "{row}");
        // The count does not enter: from c = 2 (g = 2) timeout(c) would differ.
        let c = number(&row["c"]) as u32;
        assert_eq!(pm.timeout_duration(c).as_millis() as u64 == base_eff, c < 2, "{row}");
    }
}

#[test]
fn unanchored_arms() {
    let v = vector();
    let rows = rows(&v, "unanchoredArms");
    let arms: Vec<&str> = rows.iter().map(|r| r["arm"].as_str().expect("arm")).collect();
    assert_eq!(
        arms,
        [
            "rebroadcast-rearmBase",
            "catch-up-arm-after-timeout",
            "announce-a-rearm",
            "return-from-catch-up",
            "entry-into-timed-out-view",
            "entry-by-f+1-timeouts-own-timeout-signed"
        ]
    );
    for row in rows {
        let g = grid(&v, number(&row["blockIntervalMs"]));
        let now = number(&row["nowMs"]);
        // The count the view is entered with; the arm ignores it.
        let c = row.get("c").map_or(0, number) as u32;
        let mut pm = pacemaker(&v, g, now);
        pm.reset_for_view(1, 0);
        assert_eq!(pm.armed_deadline_ms(), Some(number(&row["deadlineMs"])), "{row}");
        // Contrast: the anchored arm with that count would be later. The
        // vector's `anchoredWouldBeMs` is AM46's (`anchor + timeout(c)`);
        // the engine's AM46a arm lies between `now + timeout(c)` and it.
        let anchor = g.view_timer_anchor_ms(parent_time(row), now);
        let timeout = pm.timeout_duration(c).as_millis() as u64;
        assert_eq!(anchor + timeout, number(&row["anchoredWouldBeMs"]), "{row}");
        pm.reset_anchored(1, c, parent_time(row));
        let base_eff = number(&v["constants"]["effectiveBaseMs"]);
        let margin = profile1_view_timer_margin_ms(timeout, g.interval_ms, base_eff);
        let am46a = (now + timeout).max(anchor + margin);
        assert_eq!(pm.armed_deadline_ms(), Some(am46a), "{row}");
        assert!(number(&row["deadlineMs"]) < am46a && am46a <= number(&row["anchoredWouldBeMs"]), "{row}");
    }
}

/// `AM46a` (ruled 2026-12-09): the rows of the `am46a` section follow from
/// their own inputs by the ruled integer arithmetic, independently of the
/// engine (checked in `am46a_rows_on_the_engine`).
#[test]
fn am46a_rows_follow_the_ruled_arithmetic() {
    let v = vector();
    let rows = v["am46a"]["rows"].as_array().expect("am46a rows");
    assert_eq!(rows.len(), 75, "five shapes, three entries, five back-off steps");
    let mut terms = std::collections::BTreeSet::new();
    for row in rows {
        let n = |key: &str| u128::from(number(&row[key]));
        let (interval, base, timeout) = (n("blockIntervalMs"), n("baseTimeoutMs"), n("timeoutMs"));
        let margin = timeout.min((timeout * interval).div_ceil(2 * base));
        assert_eq!(margin, n("marginMs"), "{row}");
        let (by_entry, by_anchor) = (n("entryMs") + timeout, n("anchorMs") + margin);
        assert_eq!(by_entry.max(by_anchor), n("deadlineMs"), "{row}");
        // Never earlier than an unanchored timer, never later than AM46.
        assert!(by_entry <= n("deadlineMs") && n("deadlineMs") <= n("am46DeadlineMs"), "{row}");
        // base >= 1.5 I: the AM45 timer, value for value.
        if 2 * base >= 3 * interval {
            assert_eq!(n("deadlineMs"), by_entry, "{row}");
        }
        terms.insert((row["shape"].as_str().expect("shape"), row["term"].as_str().expect("term")));
    }
    assert!(terms.contains(&("G6", "anchor+margin")) && terms.contains(&("G6", "entry+timeout")));
    assert!(!terms.contains(&("G12", "anchor+margin")), "chain 94's shape never arms by the anchor");
    for row in v["am46a"]["restart"].as_array().expect("am46a restart") {
        let n = |key: &str| number(&row[key]);
        assert_eq!(n("deadlineMs"), (n("restartMs") + n("baseTimeoutMs")).max(n("anchorMs") + n("marginMs")), "{row}");
    }
}

/// `AM46a`'s 75 rows on the engine: each row's own timers, committee and
/// grid; the anchor, `timeout(c)`, the margin function, the deadline
/// function, and the deadline a `Pacemaker` arms at view entry by a QC or a
/// TC (`reset_anchored` with the count).
#[test]
fn am46a_rows_on_the_engine() {
    let v = vector();
    let rows = v["am46a"]["rows"].as_array().expect("am46a rows");
    assert_eq!(rows.len(), 75);
    let genesis = number(&v["constants"]["genesisTime"]);
    for row in rows {
        let n = |key: &str| number(&row[key]);
        let (interval, base, max) = (n("blockIntervalMs"), n("baseTimeoutMs"), n("maxTimeoutMs"));
        let g = SlotGrid { genesis_time: genesis, interval_ms: interval };
        let (entry, c) = (n("entryMs"), n("c") as u32);
        let anchor = g.view_timer_anchor_ms(parent_time(row), entry);
        assert_eq!(anchor, n("anchorMs"), "anchor: {row}");
        // The row's genesis timers are their own effective values.
        let (base_eff, max_eff) = profile1_effective_timeouts_ms(base, max, interval);
        assert_eq!((base_eff, max_eff), (base, max), "{row}");
        let mut pm = pacemaker_with(g, base_eff, max_eff, n("n") as usize, entry);
        assert_eq!(u64::from(pm.backoff_group()), n("g"), "g: {row}");
        let timeout = pm.timeout_duration(c).as_millis() as u64;
        assert_eq!(timeout, n("timeoutMs"), "timeout(c): {row}");
        let margin = profile1_view_timer_margin_ms(timeout, interval, base_eff);
        assert_eq!(margin, n("marginMs"), "m(c): {row}");
        assert_eq!(profile1_view_timer_deadline_ms(entry, anchor, timeout, margin), n("deadlineMs"), "deadline fn: {row}");
        pm.reset_anchored(1, c, parent_time(row));
        assert_eq!(pm.armed_deadline_ms(), Some(n("deadlineMs")), "armed: {row}");
        let term = term(entry + timeout, anchor + margin);
        assert_eq!(term, row["term"].as_str().expect("term"), "term: {row}");
    }
}

/// `AM46a`'s 15 restart rows on the engine: `max(now + base_eff, anchor + m(0))`
/// with entry = the restart time, the restart arm armed with count 0.
#[test]
fn am46a_restart_rows() {
    let v = vector();
    let rows = v["am46a"]["restart"].as_array().expect("am46a restart");
    assert_eq!(rows.len(), 15, "five shapes, three entries");
    let genesis = number(&v["constants"]["genesisTime"]);
    for row in rows {
        let n = |key: &str| number(&row[key]);
        let (interval, base) = (n("blockIntervalMs"), n("baseTimeoutMs"));
        let g = SlotGrid { genesis_time: genesis, interval_ms: interval };
        let restart = n("restartMs");
        let anchor = g.view_timer_anchor_ms(parent_time(row), restart);
        assert_eq!(anchor, n("anchorMs"), "anchor: {row}");
        let (base_eff, max_eff) = profile1_effective_timeouts_ms(base, 0, interval);
        assert_eq!(base_eff, base);
        let margin = profile1_view_timer_margin_ms(base_eff, interval, base_eff);
        assert_eq!(margin, n("marginMs"), "m(0): {row}");
        assert_eq!(profile1_view_timer_deadline_ms(restart, anchor, base_eff, margin), n("deadlineMs"), "deadline fn: {row}");
        // n = 7 as in the rows; the count does not enter the restart arm.
        let mut pm = pacemaker_with(g, base_eff, max_eff, 7, restart);
        pm.reset_anchored(1, 0, parent_time(row));
        assert_eq!(pm.armed_deadline_ms(), Some(n("deadlineMs")), "armed: {row}");
    }
}
