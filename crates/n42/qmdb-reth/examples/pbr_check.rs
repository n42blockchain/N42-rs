// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Recomputes the committee-pool `parentBeaconRoot` for dumped rows.
//!
//! On a chain whose genesis enables `hotstuff.committeePool`, every header's
//! `parentBeaconRoot` is the Blake3 of its parent's simulated committee
//! evidence. This builds the pool from a genesis exactly as the node does
//! (`HotStuffConsensus::new`: `HotStuffGenesisConfig::from_genesis` then
//! `committee_pool()`), recomputes the root of every row and compares it with
//! the one the row expects.
//!
//! ```text
//! cargo run --release -p n42-qmdb-reth --example pbr_check -- \
//!   --genesis <genesis.json> --rows <rows.jsonl|rows.csv> [--number-is-child]
//! ```
//!
//! The genesis is read in place and only `poolSize`, `committeeSize` and
//! `rampBlocks` are ever printed: never the seed or any other content.
//!
//! A row names the parent `(number, hash, receiptsRoot)` and the expected
//! `parentBeaconRoot` of its child. Rows are JSONL (one object per line) or
//! CSV/TSV (a header line naming the columns, or no header and the columns
//! in that order). Field names are matched case-insensitively with `_` and
//! `-` ignored, through the alias table [`ALIASES`]; numbers are decimal or
//! `0x` hex, JSON numbers or strings. A row that names only `childNumber`
//! is the child's (its parent is one below); `--number-is-child` reads
//! `number` the same way. Blank lines and lines starting with `#` are skipped.

use alloy_genesis::Genesis;
use alloy_primitives::B256;
use n42_qmdb_reth::HotStuffGenesisConfig;
use std::{collections::HashMap, path::PathBuf, process::ExitCode};

/// Which row field each column name stands for. Extend here when gov5's
/// dump names a column differently.
const ALIASES: &[(Field, &[&str])] = &[
    (Field::Number, &["number", "parentnumber", "blocknumber", "parent", "num", "height"]),
    (Field::ChildNumber, &["childnumber", "child"]),
    (Field::Hash, &["hash", "parenthash", "blockhash"]),
    (Field::ReceiptsRoot, &["receiptsroot", "parentreceiptsroot", "receipts", "receiptroot"]),
    (
        Field::Expected,
        &[
            "parentbeaconroot",
            "childparentbeaconroot",
            "expected",
            "expectedroot",
            "beaconroot",
            "pbr",
            "childpbr",
        ],
    ),
];

/// Columns in this order when a CSV has no header.
const POSITIONAL: [Field; 4] = [Field::Number, Field::Hash, Field::ReceiptsRoot, Field::Expected];

/// How many mismatches are printed.
const SHOW_MISMATCHES: usize = 10;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Field {
    Number,
    ChildNumber,
    Hash,
    ReceiptsRoot,
    Expected,
}

fn field_of(name: &str) -> Option<Field> {
    let key: String = name.chars().filter(|c| *c != '_' && *c != '-' && !c.is_whitespace()).collect::<String>().to_ascii_lowercase();
    ALIASES.iter().find(|(_, names)| names.contains(&key.as_str())).map(|(field, _)| *field)
}

/// One row: the parent and the root its child carries.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Row {
    /// Line in the rows file, 1-based.
    line: usize,
    parent_number: u64,
    parent_hash: B256,
    parent_receipts_root: B256,
    expected: B256,
}

fn parse_u64(text: &str) -> Result<u64, String> {
    let text = text.trim().trim_matches('"');
    match text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        Some(hex) => u64::from_str_radix(hex, 16).map_err(|e| format!("{text:?}: {e}")),
        None => text.parse().map_err(|e| format!("{text:?}: {e}")),
    }
}

fn parse_b256(text: &str) -> Result<B256, String> {
    let text = text.trim().trim_matches('"');
    let text = if text.starts_with("0x") || text.starts_with("0X") { text.to_string() } else { format!("0x{text}") };
    text.parse().map_err(|e| format!("{text:?}: {e}"))
}

/// Builds a row from named raw values.
fn row_from(line: usize, values: &HashMap<Field, String>, number_is_child: bool) -> Result<Row, String> {
    let get = |field: Field, what: &str| values.get(&field).ok_or_else(|| format!("line {line}: no {what} column"));
    let parent_number = match (values.get(&Field::Number), values.get(&Field::ChildNumber)) {
        (Some(n), _) if !number_is_child => parse_u64(n)?,
        (Some(n), _) | (None, Some(n)) => parse_u64(n)?
            .checked_sub(1)
            .ok_or_else(|| format!("line {line}: child number 0 has no parent"))?,
        (None, None) => return Err(format!("line {line}: no number column")),
    };
    Ok(Row {
        line,
        parent_number,
        parent_hash: parse_b256(get(Field::Hash, "hash")?).map_err(|e| format!("line {line}: hash {e}"))?,
        parent_receipts_root: parse_b256(get(Field::ReceiptsRoot, "receiptsRoot")?)
            .map_err(|e| format!("line {line}: receiptsRoot {e}"))?,
        expected: parse_b256(get(Field::Expected, "parentBeaconRoot")?)
            .map_err(|e| format!("line {line}: parentBeaconRoot {e}"))?,
    })
}

/// Parses a JSONL or CSV/TSV rows file (detected from its first data line).
fn parse_rows(text: &str, number_is_child: bool) -> Result<Vec<Row>, String> {
    let mut rows = Vec::new();
    let mut header: Option<Vec<Option<Field>>> = None;
    let mut first = true;
    for (index, raw) in text.lines().enumerate() {
        let line = index + 1;
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed.starts_with('{') {
            let value: serde_json::Value =
                serde_json::from_str(trimmed).map_err(|e| format!("line {line}: not JSON: {e}"))?;
            let object = value.as_object().ok_or_else(|| format!("line {line}: not a JSON object"))?;
            let mut values = HashMap::new();
            for (key, value) in object {
                if let Some(field) = field_of(key) {
                    let text = match value {
                        serde_json::Value::String(s) => s.clone(),
                        other => other.to_string(),
                    };
                    values.insert(field, text);
                }
            }
            rows.push(row_from(line, &values, number_is_child)?);
            first = false;
            continue;
        }
        let cells: Vec<&str> = trimmed.split([',', '\t', ';']).map(str::trim).collect();
        if first {
            first = false;
            // A header names its columns; a data line starts with a number.
            if parse_u64(cells[0]).is_err() {
                header = Some(cells.iter().map(|c| field_of(c.trim_matches('"'))).collect());
                continue;
            }
        }
        let columns: Vec<Option<Field>> = header.clone().unwrap_or_else(|| POSITIONAL.iter().copied().map(Some).collect());
        let mut values = HashMap::new();
        for (column, cell) in columns.iter().zip(&cells) {
            if let Some(field) = column {
                values.insert(*field, (*cell).to_string());
            }
        }
        rows.push(row_from(line, &values, number_is_child)?);
    }
    Ok(rows)
}

struct Args {
    genesis: PathBuf,
    rows: PathBuf,
    number_is_child: bool,
    live_from: Option<u64>,
}

fn parse_args() -> Result<Args, String> {
    let mut genesis = None;
    let mut rows = None;
    let mut number_is_child = false;
    let mut live_from = None;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--genesis" => genesis = args.next().map(PathBuf::from),
            "--rows" => rows = args.next().map(PathBuf::from),
            "--number-is-child" => number_is_child = true,
            "--live-from" => live_from = Some(parse_u64(&args.next().ok_or("--live-from <n>")?)?),
            "-h" | "--help" => {
                return Err("usage: pbr_check --genesis <genesis.json> --rows <rows.jsonl|rows.csv> [--number-is-child] [--live-from <n>]".into())
            }
            other => return Err(format!("unknown argument {other:?}")),
        }
    }
    Ok(Args {
        genesis: genesis.ok_or("--genesis <path> is required")?,
        rows: rows.ok_or("--rows <path> is required")?,
        number_is_child,
        live_from,
    })
}

fn main() -> ExitCode {
    match run() {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(1),
        Err(err) => {
            eprintln!("pbr_check: {err}");
            ExitCode::from(2)
        }
    }
}

/// Builds the pool and checks every row; `Ok(true)` when all match.
fn run() -> Result<bool, String> {
    let args = parse_args()?;
    // Errors below deliberately carry no genesis content: the file may be private.
    let genesis_text = std::fs::read_to_string(&args.genesis).map_err(|e| format!("cannot read the genesis: {}", e.kind()))?;
    let genesis: Genesis = serde_json::from_str(&genesis_text).map_err(|_| "the genesis is not a genesis JSON".to_string())?;
    drop(genesis_text);
    let hotstuff = HotStuffGenesisConfig::from_genesis(&genesis)
        .map_err(|_| "the genesis has no readable hotstuff config".to_string())?;
    drop(genesis);
    let profile1 = if hotstuff.profile1().is_some() { "valid" } else { "absent or invalid" };
    let started = std::time::Instant::now();
    // The node's own path (`HotStuffConsensus::new`).
    let pool = hotstuff
        .committee_pool()
        .map_err(|_| "the genesis committee pool could not be built".to_string())?
        .ok_or("the genesis has no enabled committee pool")?;
    let config = pool.config();
    let (pool_size, committee_size, ramp_blocks) = (config.pool_size, config.committee_size, config.ramp_blocks);
    println!(
        "pool       : poolSize {pool_size}, committeeSize {committee_size}, rampBlocks {ramp_blocks} (built in {:.2} s); profile 1 {profile1}",
        started.elapsed().as_secs_f64()
    );

    let rows_text = std::fs::read_to_string(&args.rows).map_err(|e| format!("cannot read {}: {e}", args.rows.display()))?;
    let rows = parse_rows(&rows_text, args.number_is_child)?;

    let mut matched = 0usize;
    let mut mismatches = Vec::new();
    let mut errors = Vec::new();
    for row in &rows {
        match pool.parent_beacon_root(row.parent_number, &row.parent_hash, &row.parent_receipts_root) {
            Ok(got) if got == row.expected => matched += 1,
            Ok(got) => mismatches.push((row, got)),
            Err(err) => errors.push((row, err.to_string())),
        }
    }
    let total = rows.len();
    let bad: std::collections::HashSet<usize> =
        mismatches.iter().map(|(r, _)| r.line).chain(errors.iter().map(|(r, _)| r.line)).collect();
    let live_from = args.live_from.unwrap_or(u64::MAX);
    let boundary = ramp_blocks.saturating_sub(2)..=ramp_blocks.saturating_add(1);
    type Bucket<'a> = (&'a str, Box<dyn Fn(u64) -> bool + 'a>);
    let buckets: [Bucket<'_>; 4] = [
        ("mid-ramp (parent < rampBlocks)", Box::new(|n| n < ramp_blocks)),
        ("ramp boundary (rampBlocks-2 ..= rampBlocks+1)", Box::new(|n| boundary.contains(&n))),
        ("post-ramp (rampBlocks <= parent < live-from)", Box::new(|n| n >= ramp_blocks && n < live_from)),
        ("live (parent >= --live-from)", Box::new(|n| n >= live_from)),
    ];
    for (name, belongs) in &buckets {
        let in_bucket: Vec<&Row> = rows.iter().filter(|r| belongs(r.parent_number)).collect();
        let ok = in_bucket.iter().filter(|r| !bad.contains(&r.line)).count();
        println!("bucket     : {name}: matched {ok} / {}", in_bucket.len());
    }
    println!("matched {matched} / total {total}");
    for (row, got) in mismatches.iter().take(SHOW_MISMATCHES) {
        println!(
            "mismatch   : line {} parent {} expected {} got {} active {}",
            row.line,
            row.parent_number,
            row.expected,
            got,
            pool.active_size(row.parent_number)
        );
    }
    if mismatches.len() > SHOW_MISMATCHES {
        println!("mismatch   : ... {} more", mismatches.len() - SHOW_MISMATCHES);
    }
    for (row, err) in errors.iter().take(SHOW_MISMATCHES) {
        println!("error      : line {} parent {}: {err}", row.line, row.parent_number);
    }
    Ok(matched == total && total > 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    const HASH: &str = "0xa0a1a2a3a4a5a6a7a8a9aaabacadaeafa0a1a2a3a4a5a6a7a8a9aaabacadaeaf";
    const RECEIPTS: &str = "0x505152535455565758595a5b5c5d5e5f505152535455565758595a5b5c5d5e5f";
    /// gov5's `blspool` root for the toy pool at block 50.
    const SMALL_ROOT: &str = "0xdf00895126b3239482f9ee27b014074e293bd66af85e2746be9ac92ae2a5f172";

    #[test]
    fn jsonl_and_csv_read_the_same_row() {
        let jsonl = format!(
            "{{\"parentNumber\":\"0x32\",\"parentHash\":\"{HASH}\",\"receiptsRoot\":\"{RECEIPTS}\",\"childParentBeaconRoot\":\"{SMALL_ROOT}\"}}\n"
        );
        let csv = format!("# toy\nnumber,hash,receipts_root,parent_beacon_root\n50,{HASH},{RECEIPTS},{SMALL_ROOT}\n");
        let bare = format!("50\t{HASH}\t{RECEIPTS}\t{SMALL_ROOT}\n");
        let child = format!("{{\"childNumber\":51,\"hash\":\"{HASH}\",\"receiptsRoot\":\"{RECEIPTS}\",\"parentBeaconRoot\":\"{SMALL_ROOT}\"}}\n");
        let a = parse_rows(&jsonl, false).unwrap();
        let b = parse_rows(&csv, false).unwrap();
        let c = parse_rows(&bare, false).unwrap();
        let d = parse_rows(&child, false).unwrap();
        assert_eq!(a.len(), 1);
        for rows in [&b, &c, &d] {
            assert_eq!(rows[0].parent_number, a[0].parent_number);
            assert_eq!(rows[0].expected, a[0].expected);
        }
        assert_eq!(a[0].parent_number, 50);
        assert_eq!(parse_rows(&csv.replace("\n50,", "\n51,"), true).unwrap()[0].parent_number, 50);
    }

    #[test]
    fn the_toy_pool_from_a_genesis_matches_gov5() {
        let genesis: Genesis =
            serde_json::from_str(include_str!("../testdata/pbr_check/genesis_toy.json")).unwrap();
        let pool = HotStuffGenesisConfig::from_genesis(&genesis).unwrap().committee_pool().unwrap().unwrap();
        let rows = parse_rows(include_str!("../testdata/pbr_check/rows_toy.csv"), false).unwrap();
        assert!(!rows.is_empty());
        for row in rows {
            let got = pool.parent_beacon_root(row.parent_number, &row.parent_hash, &row.parent_receipts_root).unwrap();
            assert_eq!(got, row.expected, "line {}", row.line);
        }
    }
}
