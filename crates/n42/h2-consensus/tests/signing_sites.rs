// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Every place that signs with the validator's key, with the check that stands
//! before it. A call that is new, gone or moved to another function fails here.
//!
//! It reads the sources and runs nothing. It does not see a check that is
//! taken away before a listed call: the column names it, the tests of that
//! check hold it. Nor does it see a signing function that is passed on without
//! being called (`map(BlsSecretKey::sign)`) or called with its types written
//! out, a new function that signs under another name (it belongs in `CALLS`),
//! or a crate that is not in `SOURCES`.

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

/// The sources that can hold the validator's key, from `crates/n42`.
const SOURCES: [&str; 6] =
    ["h2-consensus/src", "h2-node/src", "h2-node/examples/h2_validator.rs", "h2-execution/src", "h2-el-rpc/src", "h2-net/src"];

/// What signs: the key's own calls and the header profile's functions, which
/// seal with the key they are given.
const CALLS: [&str; 12] = [
    "sign",
    "sign_h2_v4",
    "sign_with_dst",
    "sign_hash",
    "seal_header",
    "gov5_h2_header_for_view",
    "gov5_h2_header_for_view_with_qc",
    "normalize_to_gov5_h2",
    "normalize_to_gov5_h2_from_header",
    "normalize_to_gov5_h2_with_header",
    "normalize_to_gov5_h2_with_header_with_qc",
    "normalize_to_gov5_h2_from_header_with_qc",
];

/// File, function, calls in it, and the check before them.
const SITES: [(&str, &str, usize, &str); 22] = [
    ("h2-consensus/src/committee_pool.rs", "build_evidence", 1, "the committee pool's keys, not the validator's"),
    ("h2-consensus/src/header_profile.rs", "gov5_h2_header_for_view", 1, "hands its caller's key on"),
    ("h2-consensus/src/header_profile.rs", "gov5_h2_header_for_view_with_qc", 1, "hands its caller's key on"),
    ("h2-consensus/src/header_profile.rs", "normalize_to_gov5_h2", 1, "hands its caller's key on"),
    ("h2-consensus/src/header_profile.rs", "normalize_to_gov5_h2_from_header", 1, "hands its caller's key on"),
    ("h2-consensus/src/header_profile.rs", "normalize_to_gov5_h2_from_header_with_qc", 1, "hands its caller's key on"),
    ("h2-consensus/src/header_profile.rs", "normalize_to_gov5_h2_with_header", 1, "hands its caller's key on"),
    ("h2-consensus/src/header_profile.rs", "normalize_to_gov5_h2_with_header_with_qc", 1, "hands its caller's key on"),
    ("h2-consensus/src/header_profile.rs", "seal_header", 1, "signs with its caller's key"),
    ("h2-consensus/src/protocol/proposal.rs", "on_block_imported", 1, "signs_nothing; a progress vote, never counted as a vote"),
    ("h2-consensus/src/protocol/proposal.rs", "on_block_ready", 2, "committed_head_gate, for the proposal and the own Round 1 vote"),
    ("h2-consensus/src/protocol/proposal.rs", "process_prepare_qc", 1, "committed_head_gate"),
    ("h2-consensus/src/protocol/proposal.rs", "send_vote", 1, "committed_head_gate"),
    ("h2-consensus/src/protocol/quorum.rs", "sign", 2, "the signing profile's own call"),
    ("h2-consensus/src/protocol/test_equivocation.rs", "sign_equivocating_twin", 3, "built with test-hooks only"),
    ("h2-consensus/src/protocol/timeout.rs", "advance_with_tc", 1, "signs_nothing; a NewView"),
    ("h2-consensus/src/protocol/timeout.rs", "own_timeout_message", 1, "signs_nothing; a Timeout waits for no commit"),
    ("h2-consensus/src/protocol/view_report.rs", "view_report", 1, "none once a conflict is found"),
    ("h2-consensus/src/protocol/vote_hello.rs", "sign_vote_hello", 1, "none: it names a peer, no block and no view"),
    ("h2-consensus/src/protocol/voting.rs", "cast_leader_commit_vote", 1, "signs_nothing, then committed_head_gate"),
    ("h2-node/src/service.rs", "install_chain_sealer", 1, "not reached: SEAL_AHEAD is false"),
    ("h2-node/src/service.rs", "with_gov5_h2_profile", 2, "an own block's seal, after reserve_proposal"),
];

/// `text` without comments, strings and what is built for tests only; the
/// lines stay where they are.
fn code(text: &str) -> String {
    let bytes = text.as_bytes();
    let (mut out, mut at) = (Vec::with_capacity(bytes.len()), 0);
    let blank = |out: &mut Vec<u8>, part: &[u8]| out.extend(part.iter().map(|byte| if *byte == b'\n' { b'\n' } else { b' ' }));
    while at < bytes.len() {
        let rest = &bytes[at..];
        let len = if rest.starts_with(b"//") {
            rest.iter().position(|byte| *byte == b'\n').unwrap_or(rest.len())
        } else if rest.starts_with(b"/*") {
            rest.windows(2).position(|two| two == b"*/").map_or(rest.len(), |end| end + 2)
        } else if rest.starts_with(b"r#\"") {
            rest.windows(2).position(|two| two == b"\"#").map_or(rest.len(), |end| end + 2)
        } else if rest[0] == b'"' {
            let mut end = 1;
            while end < rest.len() && rest[end] != b'"' {
                end += if rest[end] == b'\\' { 2 } else { 1 };
            }
            (end + 1).min(rest.len())
        } else if rest.starts_with(b"'\\") {
            rest.iter().skip(3).position(|byte| *byte == b'\'').map_or(rest.len(), |end| end + 4)
        } else if rest.len() > 2 && rest[0] == b'\'' && rest[2] == b'\'' {
            3
        } else {
            0
        };
        if len == 0 {
            out.push(rest[0]);
            at += 1;
        } else {
            blank(&mut out, &rest[..len]);
            at += len;
        }
    }
    let mut text = String::from_utf8_lossy(&out).into_owned();
    while let Some(from) = text.find("#[cfg(test)]") {
        // What it stands on: up to the `;` or the closing brace of an item, the
        // comma after a field or an arm, or the brace that ends those.
        let (mut braces, mut inner) = (0, 0);
        let mut end = text.len();
        let bytes = text.as_bytes();
        for (index, byte) in text.bytes().enumerate().skip(from) {
            braces += i32::from(byte == b'{') - i32::from(byte == b'}');
            if braces < 0 {
                end = index;
                break;
            }
            if braces == 0 {
                let arrow = byte == b'>' && matches!(bytes[index - 1], b'-' | b'=');
                inner += i32::from(matches!(byte, b'(' | b'[' | b'<')) - i32::from(matches!(byte, b')' | b']' | b'>') && !arrow);
            }
            if braces == 0 && (byte == b';' || byte == b'}' || byte == b',') && inner == 0 {
                end = index + 1;
                break;
            }
        }
        let lines = "\n".repeat(text[from..end].matches('\n').count());
        text.replace_range(from..end, &lines);
    }
    text
}

const fn in_a_name(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

/// The function each call of [`CALLS`] in `code` stands in, with its line.
fn sites(code: &str) -> Vec<(String, usize)> {
    let mut found = Vec::new();
    let mut function = String::new();
    let mut before = "";
    for (number, line) in code.lines().enumerate() {
        let bytes = line.as_bytes();
        let mut at = 0;
        while at < bytes.len() {
            let len = bytes[at..].iter().take_while(|byte| in_a_name(**byte)).count();
            if len == 0 {
                at += 1;
                continue;
            }
            let word = &line[at..at + len];
            if before == "fn" {
                function = word.to_owned();
            } else if CALLS.contains(&word) && line[at + len..].trim_start().starts_with('(') {
                found.push((function.clone(), number + 1));
            }
            before = word;
            at += len;
        }
    }
    found
}

fn files(path: &Path, out: &mut Vec<PathBuf>) {
    if path.is_file() {
        out.push(path.to_owned());
        return;
    }
    for entry in std::fs::read_dir(path).expect("a source directory") {
        let path = entry.expect("an entry").path();
        let tests = path.file_name().is_some_and(|name| name.to_string_lossy().ends_with("tests.rs") || name == "tests");
        if path.is_dir() && !tests || path.extension().is_some_and(|kind| kind == "rs") && !tests {
            files(&path, out);
        }
    }
}

#[test]
fn every_signature_stands_behind_a_named_check() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().expect("crates/n42");
    let mut paths = Vec::new();
    for source in SOURCES {
        files(&root.join(source), &mut paths);
    }
    let mut found = BTreeMap::<(String, String), Vec<usize>>::new();
    for path in &paths {
        let name = path.strip_prefix(root).expect("below").to_string_lossy().into_owned();
        for (function, line) in sites(&code(&std::fs::read_to_string(path).expect("a source"))) {
            found.entry((name.clone(), function)).or_default().push(line);
        }
    }
    let listed: BTreeMap<_, _> = SITES.iter().map(|(file, function, calls, _)| ((*file, *function), *calls)).collect();
    let mut wrong = Vec::new();
    for ((file, function), lines) in &found {
        let known = listed.get(&(file.as_str(), function.as_str())).copied().unwrap_or(0);
        if known != lines.len() {
            wrong.push(format!("{file}: `{function}` signs in {} places (lines {lines:?}), {known} listed", lines.len()));
        }
    }
    for (file, function) in listed.keys().filter(|(file, function)| !found.contains_key(&((*file).to_owned(), (*function).to_owned()))) {
        wrong.push(format!("{file}: `{function}` signs no more"));
    }
    assert!(
        wrong.is_empty(),
        "the places that sign have changed:\n  {}\nFor a new one: say which check stands before the signature. What endorses a block asks \
         `committed_head_gate` (a header to be built: `reserve_proposal`), anything else at least `signs_nothing`, and the lock and the \
         record are on the disk first. Then write the place, the number of calls and that check into SITES of {}. One that signs no more \
         is taken out.",
        wrong.join("\n  "),
        file!(),
    );
}

/// What the search has to see and what it has to leave out.
#[test]
fn a_call_is_found_wherever_it_stands() {
    let text = r#"
fn one() { key . sign(&m); BlsSecretKey::sign_h2_v4(&key, &m); }
// key.sign(&m)
fn two() { log("key.sign(m)"); let quote = '"'; key.sign (&m); design(&m); let sign = 1; }
#[cfg(test)]
mod tests { fn three() { key.sign(&m); } }
fn four() {
    key
        .sign(&m)
}
struct Five {
    #[cfg(test)]
    seen: HashMap<u8, fn(u8, u8) -> u8>,
    kept: u8,
}
fn six() { key.sign(&m); let five = Five { #[cfg(test)] seen: HashMap::new(), kept: 1 }; key.sign(&m); }
fn seven() { let five = Five { kept: 1, #[cfg(test)] seen: HashMap::new() }; key.sign(&m); }
#[cfg(test)]
fn eight(a: u8, b: u8) -> Result<u8, u8> { if a < b { key.sign(&m); } Ok(a) }
fn nine() { normalize_to_gov5_h2(&key); }
"#;
    let found = sites(&code(text));
    let expected = [("one", 2), ("one", 2), ("two", 4), ("four", 9), ("six", 16), ("six", 16), ("seven", 17), ("nine", 20)];
    assert_eq!(found, expected.map(|(function, line)| (function.to_owned(), line)));
}
