// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The profile-1 offline snapshot bundle (gate 4a), in the layout gov5's
//! `n42-reth-state-dump --bundle` writes and its `n42 init-snapshot --bundle`
//! reads (`docs/PROFILE1_SNAPSHOT_JOIN.md`):
//!
//! | file | content |
//! | --- | --- |
//! | `state.jsonl` | reth init-state JSONL, root line = header(P+1).stateRoot |
//! | `state.jsonl.header.rlp` | header(P), raw RLP |
//! | `qmdb.bin` | portable QMDB `0x03` at (P, hash P), root = header(P+1).stateRoot |
//! | `next-header.rlp` | header(P+1), raw RLP |
//! | `commit-qc.bin` | SYNC §5.2 `commit_qc/1` payload: `qc_len u32 ‖ QC ‖ count u16 ‖ count × (u32 len ‖ header RLP)`, little-endian, headers from the QC's block down to max(P-255, 1) |
//! | `block.rlp` | block P, gov5's `[header, txs, verifiers, rewards]` |
//! | `next-block.rlp` | optional: block P+1 in the same form; listed in the manifest when it is there |
//! | `bundle.json` | manifest: chain, pivot, root, anchor, sha256 of every file |
//!
//! [`FORMAT_2`] adds a file and a field, and leaves nothing optional:
//!
//! | file | content |
//! | --- | --- |
//! | `codes.bin` | the code of every live account with code, once each: `u32 LE length ‖ code`, ascending by keccak |

use alloy_primitives::B256;
use n42_header::N42Header;
use sha2::Digest as _;
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

/// The state JSONL.
pub const STATE: &str = "state.jsonl";
/// Header P.
pub const HEADER: &str = "state.jsonl.header.rlp";
/// The portable QMDB snapshot.
pub const QMDB: &str = "qmdb.bin";
/// Header P+1.
pub const NEXT_HEADER: &str = "next-header.rlp";
/// The `commit_qc/1` payload.
pub const COMMIT_QC: &str = "commit-qc.bin";
/// Block P.
pub const BLOCK: &str = "block.rlp";
/// Block P+1; optional but in [`FORMAT_2`].
pub const NEXT_BLOCK: &str = "next-block.rlp";
/// Each contract code once ([`FORMAT_2`]).
pub const CODES: &str = "codes.bin";
/// The manifest's fields for people, checked to be texts ([`FORMAT_2`]).
const TEXTS: [&str; 2] = ["root_label", "anchor_domain"];
/// The manifest's name for the state root after P+1 ([`FORMAT_2`]).
pub const NEXT_STATE_ROOT: &str = "next_state_root";
/// The manifest.
pub const MANIFEST: &str = "bundle.json";
/// The manifest's format tag (CP1, `docs/CP1_CHECKPOINT_START.md` ruling 6;
/// gov5 writes it since `90cc889a`).
pub const FORMAT: &str = "n42-cp1-bundle/1";
/// The second version: every file and field is there, and state rows are read
/// to the letter. Read by `init`; `anchor` writes [`FORMAT`].
pub const FORMAT_2: &str = "n42-cp1-bundle/2";
/// The files a [`FORMAT_2`] manifest lists, no more and no fewer.
const FILES_2: [&str; 8] = [STATE, HEADER, NEXT_HEADER, COMMIT_QC, BLOCK, NEXT_BLOCK, QMDB, CODES];
/// The longest code in [`CODES`].
const MAX_CODE_BYTES: u32 = 16 * 1024 * 1024;
/// The pre-CP1 tag: refused on profile 1, still read elsewhere.
pub const LEGACY_FORMAT: &str = "n42-profile1-snapshot-bundle/1";

/// The bundle's manifest, gov5's field names.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Manifest {
    /// [`FORMAT`].
    pub format: String,
    /// The chain id.
    pub chain_id: u64,
    /// The genesis hash.
    pub genesis_hash: B256,
    /// P.
    pub pivot_number: u64,
    /// hash(P).
    pub pivot_hash: B256,
    /// The state after P = header(P+1).stateRoot.
    pub post_state_root: B256,
    /// 1 on profile 1.
    pub deferred_depth: u64,
    /// The anchoring `CommitQC`'s view.
    pub anchor_qc_view: u64,
    /// The block the QC names.
    pub anchor_block_number: u64,
    /// Its hash.
    pub anchor_block_hash: B256,
    /// The lowest header of `commit-qc.bin`.
    pub anchor_lowest_header: u64,
    /// sha256 (hex, no prefix) of every other file.
    pub files_sha256: BTreeMap<String, String>,
    /// Descriptive fields (`root_label`, `accounts`, ...), kept as read.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

impl Manifest {
    /// Whether the bundle is read as [`FORMAT_2`].
    pub fn is_format_2(&self) -> bool {
        self.format == FORMAT_2
    }
}

/// A JSON object none of whose names stands twice. A map read the usual way
/// keeps the last of two and says nothing.
struct UniqueNames<V>(BTreeMap<String, V>);

impl<'de, V: serde::Deserialize<'de>> serde::Deserialize<'de> for UniqueNames<V> {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Members<V>(std::marker::PhantomData<V>);
        impl<'de, V: serde::Deserialize<'de>> serde::de::Visitor<'de> for Members<V> {
            type Value = UniqueNames<V>;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("an object")
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut members = BTreeMap::new();
                while let Some(name) = map.next_key::<String>()? {
                    if members.contains_key(&name) {
                        return Err(serde::de::Error::custom(format!("{name:?} stands twice")));
                    }
                    members.insert(name, map.next_value()?);
                }
                Ok(UniqueNames(members))
            }
        }
        deserializer.deserialize_map(Members(std::marker::PhantomData))
    }
}

/// The part of a [`FORMAT_2`] manifest that must be read before its members
/// lose their order and doubles.
#[derive(serde::Deserialize)]
struct FilesNamed {
    #[serde(rename = "files_sha256")]
    _files: UniqueNames<serde_json::Value>,
}

/// The format's name, read before anything it decides about.
#[derive(serde::Deserialize)]
struct Named {
    format: String,
}

/// `text` as `0x` and exactly 64 hex digits.
pub fn hash_text(text: &str) -> Option<B256> {
    text.strip_prefix("0x").filter(|digits| digits.len() == 64).and_then(|digits| digits.parse().ok())
}

/// A [`FORMAT_2`] manifest's own rules: no name twice, every field there and
/// of its type, exactly the eight files. The values are compared later, where
/// what they are compared with is known.
fn check_format_2(json: &[u8]) -> eyre::Result<()> {
    let refuse = |err: serde_json::Error| eyre::eyre!("bundle manifest: {err}");
    let UniqueNames(fields) = serde_json::from_slice::<UniqueNames<serde_json::Value>>(json).map_err(refuse)?;
    serde_json::from_slice::<FilesNamed>(json).map_err(|err| eyre::eyre!("bundle manifest: files_sha256: {err}"))?;
    let field = |name: &str| fields.get(name).ok_or_else(|| eyre::eyre!("bundle manifest: no {name:?}, which {FORMAT_2} requires"));
    for name in [
        "genesis_hash", "pivot_hash", "post_state_root", NEXT_STATE_ROOT, "anchor_block_hash",
    ] {
        let value = field(name)?;
        if value.as_str().and_then(hash_text).is_none() {
            eyre::bail!("bundle manifest: {name} is {value}, not 0x and 64 hex digits");
        }
    }
    for name in [
        "chain_id", "pivot_number", "deferred_depth", "anchor_qc_view", "anchor_block_number", "anchor_lowest_header",
        "accounts", "storage_slots", "qmdb_live_leaves", "qmdb_next_slot", "empty_accounts",
        "empty_accounts_with_storage", "retained_empty",
    ] {
        let value = field(name)?;
        if !value.is_u64() {
            eyre::bail!("bundle manifest: {name} is {value}, not a count");
        }
    }
    for name in TEXTS {
        let value = field(name)?;
        if !value.is_string() {
            eyre::bail!("bundle manifest: {name} is {value}, not a text");
        }
    }
    let complete = field("empty_counts_complete")?;
    if *complete != serde_json::Value::Bool(true) {
        eyre::bail!("bundle manifest: empty_counts_complete is {complete}, not true");
    }
    let files = field("files_sha256")?.as_object().ok_or_else(|| eyre::eyre!("bundle manifest: files_sha256 is not an object"))?;
    for name in FILES_2 {
        let sum = files.get(name).ok_or_else(|| eyre::eyre!("bundle manifest lists no sha256 for {name}"))?;
        if !sum.as_str().is_some_and(|sum| sum.len() == 64 && sum.bytes().all(|b| b.is_ascii_hexdigit())) {
            eyre::bail!("bundle manifest: the sha256 of {name} is {sum}, not 64 hex digits");
        }
    }
    if let Some(name) = files.keys().find(|name| !FILES_2.contains(&name.as_str())) {
        eyre::bail!("bundle manifest lists {name:?}, which is no file of {FORMAT_2}");
    }
    Ok(())
}

/// What `init` says of the parts of the bundle in `dir` it did not check.
pub fn unchecked_parts(dir: &Path, manifest: &Manifest) -> Option<String> {
    let format = &manifest.format;
    if manifest.is_format_2() {
        return Some(format!(
            "bundle format {format}: NOT checked beyond its form: {NEXT_STATE_ROOT}; checked to be a text only: {}",
            TEXTS.join(", ")
        ));
    }
    let mut parts = Vec::new();
    if manifest.files_sha256.contains_key(CODES) || dir.join(CODES).exists() {
        parts.push(CODES);
    }
    if manifest.extra.contains_key(NEXT_STATE_ROOT) {
        parts.push(NEXT_STATE_ROOT);
    }
    (!parts.is_empty()).then(|| format!("bundle format {format}: ignored and NOT checked: {}", parts.join(", ")))
}

/// The block in the bundle's file `name`, its bytes checked against the hash
/// of its header ([`n42_h2_consensus::check_next_block`]).
pub fn read_block(dir: &Path, name: &str, header_hash: B256, profile1: bool) -> eyre::Result<Vec<u8>> {
    let path = dir.join(name);
    let bytes = std::fs::read(&path).map_err(|e| eyre::eyre!("{}: {e}", path.display()))?;
    n42_h2_consensus::check_next_block(&bytes, header_hash, profile1).map_err(|e| eyre::eyre!("bundle file {name}: {e}"))?;
    Ok(bytes)
}

/// Reads a [`CODES`] file of `left` bytes: it must hold exactly the codes
/// `hashes` names, each once, in ascending order.
pub fn check_codes(mut reader: impl std::io::Read, mut left: u64, hashes: &BTreeSet<B256>) -> eyre::Result<()> {
    let mut wanted = hashes.iter();
    let mut last: Option<B256> = None;
    while left > 0 {
        if left < 4 {
            eyre::bail!("{CODES}: {left} bytes left where a code's length begins");
        }
        let mut length = [0; 4];
        reader.read_exact(&mut length)?;
        left -= 4;
        let length = u32::from_le_bytes(length);
        if length == 0 {
            eyre::bail!("{CODES}: a code of length 0");
        }
        if length > MAX_CODE_BYTES {
            eyre::bail!("{CODES}: a code of {length} bytes, more than {MAX_CODE_BYTES}");
        }
        if u64::from(length) > left {
            eyre::bail!("{CODES}: a code of {length} bytes with {left} bytes left");
        }
        let mut code = vec![0; length as usize];
        reader.read_exact(&mut code)?;
        left -= u64::from(length);
        let hash = alloy_primitives::keccak256(&code);
        if let Some(last) = last.filter(|last| *last >= hash) {
            let what = if last == hash { "stands twice" } else { "is out of order" };
            eyre::bail!("{CODES}: code {hash} {what}, after {last}");
        }
        last = Some(hash);
        match wanted.next() {
            Some(want) if *want == hash => {}
            Some(want) if *want < hash => eyre::bail!("{CODES}: the code {want} of a live account is missing"),
            _ => eyre::bail!("{CODES}: no live account has the code {hash}"),
        }
    }
    if let Some(want) = wanted.next() {
        eyre::bail!("{CODES}: the code {want} of a live account is missing");
    }
    Ok(())
}

/// The code hash in a live QMDB value: an account's (a storage value has 32
/// bytes, an account's with code at least 33), flagged by bit 8.
pub fn code_hash_of_leaf(value: &[u8]) -> Option<B256> {
    (value.len() > 32 && value[0] & 8 != 0).then(|| B256::from_slice(&value[value.len() - 32..]))
}

/// sha256 of a file, hex.
pub fn sha256_file(path: &Path) -> eyre::Result<String> {
    // Streamed: a bundle's snapshot and dump run to gigabytes (CP1).
    let mut file = std::fs::File::open(path).map_err(|e| eyre::eyre!("{}: {e}", path.display()))?;
    let mut hasher = sha2::Sha256::new();
    std::io::copy(&mut file, &mut hasher).map_err(|e| eyre::eyre!("{}: {e}", path.display()))?;
    Ok(alloy_primitives::hex::encode(hasher.finalize()))
}

/// The manifest's format tag on this chain: [`FORMAT`], [`FORMAT_2`], or off profile 1
/// also [`LEGACY_FORMAT`].
pub fn check_format(format: &str, profile1: bool) -> eyre::Result<()> {
    match format {
        FORMAT | FORMAT_2 => Ok(()),
        LEGACY_FORMAT if !profile1 => Ok(()),
        LEGACY_FORMAT => eyre::bail!(
            "pre-CP1 bundle name {LEGACY_FORMAT:?}: profile 1 takes only {FORMAT:?} and {FORMAT_2:?}; re-export the bundle with the CP1 tools"
        ),
        other => eyre::bail!("bundle format {other:?}, expected {FORMAT:?} or {FORMAT_2:?}"),
    }
}

/// A header's bytes must be its canonical RLP: what it re-encodes to (CP1).
pub fn check_canonical(header: &N42Header, bytes: &[u8]) -> eyre::Result<()> {
    let mut encoded = Vec::with_capacity(bytes.len());
    alloy_rlp::Encodable::encode(header, &mut encoded);
    if encoded != bytes {
        eyre::bail!("header {} is not in canonical RLP", header.number);
    }
    Ok(())
}

/// A manifest field must be what the bundle's files come to.
pub fn check_field<T: PartialEq + std::fmt::Display>(field: &str, given: T, found: T) -> eyre::Result<()> {
    if given != found {
        eyre::bail!("bundle manifest: {field} is {given}, the bundle's files have {found}");
    }
    Ok(())
}

/// Checks the manifest of the bundle in `dir`: format, chain, genesis and the
/// sha256 of every file it lists (which must include the six data files
/// this importer reads, `block.rlp` excepted). On profile 1 only [`FORMAT`]
/// and [`FORMAT_2`] are accepted; elsewhere [`LEGACY_FORMAT`] too. The format
/// alone decides the rules; [`FORMAT_2`]'s are `check_format_2`'s.
pub fn check_manifest(dir: &Path, chain_id: u64, genesis_hash: B256, profile1: bool) -> eyre::Result<Manifest> {
    let path = dir.join(MANIFEST);
    let json = std::fs::read(&path).map_err(|e| eyre::eyre!("{}: {e}", path.display()))?;
    let refuse = |e: serde_json::Error| eyre::eyre!("{}: {e}", path.display());
    let Named { format } = serde_json::from_slice(&json).map_err(refuse)?;
    check_format(&format, profile1)?;
    if format == FORMAT_2 {
        check_format_2(&json)?;
    }
    let manifest: Manifest = serde_json::from_slice(&json).map_err(refuse)?;
    if (manifest.chain_id, manifest.genesis_hash) != (chain_id, genesis_hash) {
        eyre::bail!(
            "bundle is for chain {} genesis {}, this chain is {chain_id} genesis {genesis_hash}",
            manifest.chain_id,
            manifest.genesis_hash
        );
    }
    // The state after P is in header(P+1).
    check_field("deferred_depth", manifest.deferred_depth, 1)?;
    for name in [STATE, HEADER, QMDB, NEXT_HEADER, COMMIT_QC] {
        if !manifest.files_sha256.contains_key(name) {
            eyre::bail!("bundle manifest lists no sha256 for {name}");
        }
    }
    for (name, want) in &manifest.files_sha256 {
        if name.contains('/') || name.contains("..") {
            eyre::bail!("bundle manifest names {name:?}, not a file of the bundle");
        }
        let got = sha256_file(&dir.join(name))?;
        if !got.eq_ignore_ascii_case(want.trim_start_matches("0x")) {
            eyre::bail!("bundle file {name}: sha256 {got}, manifest says {want}");
        }
    }
    Ok(manifest)
}

/// The bundle's block P+1 ([`NEXT_BLOCK`]), its bytes checked against `next`,
/// the hash of header P+1 ([`read_block`]); `None` when
/// the bundle has none. A file that the manifest does not list, or that is not
/// that block, refuses the bundle.
pub fn next_block(dir: &Path, manifest: &Manifest, next: B256, profile1: bool) -> eyre::Result<Option<Vec<u8>>> {
    let path = dir.join(NEXT_BLOCK);
    if !manifest.files_sha256.contains_key(NEXT_BLOCK) {
        if path.exists() {
            eyre::bail!("bundle holds {NEXT_BLOCK} and its manifest lists no sha256 for it");
        }
        return Ok(None);
    }
    read_block(dir, NEXT_BLOCK, next, profile1).map(Some)
}

/// Decodes a `commit_qc/1` payload: the QC's wire bytes and the headers,
/// from the QC's block down.
pub fn decode_commit_qc_payload(bytes: &[u8]) -> eyre::Result<(Vec<u8>, Vec<N42Header>)> {
    let mut at = 0usize;
    let mut take = |n: usize| -> eyre::Result<&[u8]> {
        let end = at.checked_add(n).filter(|end| *end <= bytes.len()).ok_or_else(|| eyre::eyre!("commit_qc payload truncated"))?;
        let out = &bytes[at..end];
        at = end;
        Ok(out)
    };
    let qc_len = u32::from_le_bytes(take(4)?.try_into()?) as usize;
    let qc = take(qc_len)?.to_vec();
    let count = u16::from_le_bytes(take(2)?.try_into()?) as usize;
    let mut headers = Vec::with_capacity(count);
    for _ in 0..count {
        let len = u32::from_le_bytes(take(4)?.try_into()?) as usize;
        let mut rlp = take(len)?;
        let blob = rlp;
        let header = <N42Header as alloy_rlp::Decodable>::decode(&mut rlp)?;
        if !rlp.is_empty() {
            eyre::bail!("commit_qc payload: a header with trailing bytes");
        }
        check_canonical(&header, blob).map_err(|e| eyre::eyre!("commit_qc payload: header {}: {e}", header.number))?;
        headers.push(header);
    }
    if at != bytes.len() {
        eyre::bail!("commit_qc payload has {} trailing bytes", bytes.len() - at);
    }
    Ok((qc, headers))
}

/// Encodes a `commit_qc/1` payload (headers from the QC's block down).
pub fn encode_commit_qc_payload(qc: &[u8], headers: &[N42Header]) -> eyre::Result<Vec<u8>> {
    let mut out = Vec::new();
    out.extend_from_slice(&u32::try_from(qc.len())?.to_le_bytes());
    out.extend_from_slice(qc);
    out.extend_from_slice(&u16::try_from(headers.len())?.to_le_bytes());
    for header in headers {
        let mut rlp = Vec::new();
        alloy_rlp::Encodable::encode(header, &mut rlp);
        out.extend_from_slice(&u32::try_from(rlp.len())?.to_le_bytes());
        out.extend_from_slice(&rlp);
    }
    Ok(out)
}

/// Checks that `headers` (from the QC's block down) link child to parent,
/// and, when the lowest is block 1, that it extends `genesis_hash`.
pub fn check_descending_links(headers: &[N42Header], genesis_hash: B256) -> eyre::Result<()> {
    for pair in headers.windows(2) {
        if pair[0].number != pair[1].number + 1 || pair[0].parent_hash != pair[1].hash_slow() {
            eyre::bail!("commit_qc headers: {} does not extend {}", pair[0].number, pair[1].number);
        }
    }
    if let Some(lowest) = headers.last().filter(|lowest| lowest.number == 1 && lowest.parent_hash != genesis_hash) {
        eyre::bail!("commit_qc headers: block {} does not extend the genesis {genesis_hash}", lowest.number);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_consensus::Header;

    fn chain(genesis: B256, count: u64) -> Vec<N42Header> {
        let mut parent = genesis;
        let mut out: Vec<N42Header> = (1..=count)
            .map(|number| {
                let h = N42Header::from(Header { number, parent_hash: parent, ..Default::default() });
                parent = h.hash_slow();
                h
            })
            .collect();
        out.reverse();
        out
    }

    #[test]
    fn the_commit_qc_payload_round_trips_and_refuses_damage() {
        let headers = chain(B256::repeat_byte(1), 5);
        let qc = vec![7u8; 151];
        let bytes = encode_commit_qc_payload(&qc, &headers).unwrap();
        assert_eq!(decode_commit_qc_payload(&bytes).unwrap(), (qc, headers.clone()));
        assert!(decode_commit_qc_payload(&bytes[..bytes.len() - 1]).is_err());
        let mut longer = bytes;
        longer.push(0);
        assert!(decode_commit_qc_payload(&longer).is_err());
        check_descending_links(&headers, B256::repeat_byte(1)).unwrap();
        assert!(check_descending_links(&headers, B256::ZERO).unwrap_err().to_string().contains("genesis"));
        let mut gap = headers;
        gap.remove(2);
        assert!(check_descending_links(&gap, B256::repeat_byte(1)).is_err());
    }

    #[test]
    fn the_manifest_binds_chain_and_files() {
        let dir = tempfile::tempdir().unwrap();
        let mut files = BTreeMap::new();
        for name in [STATE, HEADER, QMDB, NEXT_HEADER, COMMIT_QC] {
            std::fs::write(dir.path().join(name), name.as_bytes()).unwrap();
            files.insert(name.to_owned(), sha256_file(&dir.path().join(name)).unwrap());
        }
        let manifest = Manifest {
            format: FORMAT.to_owned(),
            chain_id: 1144,
            genesis_hash: B256::repeat_byte(2),
            pivot_number: 21,
            pivot_hash: B256::repeat_byte(3),
            post_state_root: B256::repeat_byte(4),
            deferred_depth: 1,
            anchor_qc_view: 23,
            anchor_block_number: 22,
            anchor_block_hash: B256::repeat_byte(5),
            anchor_lowest_header: 1,
            files_sha256: files,
            extra: BTreeMap::new(),
        };
        std::fs::write(dir.path().join(MANIFEST), serde_json::to_vec(&manifest).unwrap()).unwrap();
        for profile1 in [true, false] {
            assert_eq!(check_manifest(dir.path(), 1144, B256::repeat_byte(2), profile1).unwrap(), manifest);
            assert!(check_manifest(dir.path(), 1143, B256::repeat_byte(2), profile1).is_err());
        }
        // The pre-CP1 name: refused on profile 1, read elsewhere.
        let legacy = Manifest { format: LEGACY_FORMAT.to_owned(), ..manifest.clone() };
        std::fs::write(dir.path().join(MANIFEST), serde_json::to_vec(&legacy).unwrap()).unwrap();
        let err = check_manifest(dir.path(), 1144, B256::repeat_byte(2), true).unwrap_err().to_string();
        assert!(err.contains("pre-CP1 bundle name") && err.contains("re-export"), "{err}");
        assert_eq!(check_manifest(dir.path(), 1144, B256::repeat_byte(2), false).unwrap(), legacy);
        // Any other name: refused everywhere.
        let other = Manifest { format: "n42-cp1-bundle/2".to_owned(), ..manifest.clone() };
        std::fs::write(dir.path().join(MANIFEST), serde_json::to_vec(&other).unwrap()).unwrap();
        for profile1 in [true, false] {
            assert!(check_manifest(dir.path(), 1144, B256::repeat_byte(2), profile1).is_err());
        }
        std::fs::write(dir.path().join(MANIFEST), serde_json::to_vec(&manifest).unwrap()).unwrap();
        std::fs::write(dir.path().join(QMDB), b"tampered").unwrap();
        assert!(check_manifest(dir.path(), 1144, B256::repeat_byte(2), true).unwrap_err().to_string().contains("sha256"));
    }

    #[test]
    fn a_codes_file_holds_the_named_codes_once_each_in_order() {
        let mut codes = [vec![0x60, 0x00], vec![0x60, 0x01], vec![0x60, 0x02, 0x60]];
        codes.sort_by_key(|code| alloy_primitives::keccak256(code));
        let hashes: BTreeSet<B256> = codes.iter().map(alloy_primitives::keccak256).collect();
        let file = |codes: &[&Vec<u8>]| -> Vec<u8> {
            codes.iter().flat_map(|code| [&(code.len() as u32).to_le_bytes()[..], code].concat()).collect()
        };
        let read = |bytes: &[u8]| check_codes(bytes, bytes.len() as u64, &hashes).map_err(|err| err.to_string());
        let [a, b, c] = &codes;
        let good = file(&[a, b, c]);
        read(&good).expect("the codes");
        check_codes(&[][..], 0, &BTreeSet::new()).expect("no code in the state");
        let with = |length: u32| [&good[..], &length.to_le_bytes()].concat();
        let other = loop_code(&hashes);
        for (bytes, want) in [
            (file(&[b, c]), "is missing"),
            (file(&[a, c]), "is missing"),
            (file(&[a, b]), "is missing"),
            (file(&[a, a, b, c]), "stands twice"),
            (file(&[b, a, c]), "is missing"),
            (file(&[a, b, c, a]), "out of order"),
            (file(&[a, b, c, &other]), "no live account"),
            (good[..good.len() - 1].to_vec(), "bytes left"),
            ([&good[..], &[1, 0, 0]].concat(), "3 bytes left"),
            (with(0), "length 0"),
            (with(MAX_CODE_BYTES + 1), "more than"),
            (with(MAX_CODE_BYTES), "with 0 bytes left"),
        ] {
            let err = read(&bytes).expect_err(want);
            assert!(err.contains(want), "{want}: {err}");
        }
    }

    /// A code whose hash is above all of `hashes`.
    fn loop_code(hashes: &BTreeSet<B256>) -> Vec<u8> {
        let last = *hashes.last().unwrap();
        (0u32..).map(|n| n.to_be_bytes().to_vec()).find(|code| alloy_primitives::keccak256(code) > last).unwrap()
    }

    #[test]
    fn a_leaf_names_a_code_only_when_it_is_an_account_with_one() {
        let hash = B256::repeat_byte(7);
        let leaf = |flags: u8| [&[flags][..], hash.as_slice()].concat();
        assert_eq!(code_hash_of_leaf(&leaf(8)), Some(hash));
        assert_eq!(code_hash_of_leaf(&leaf(3)), None);
        assert_eq!(code_hash_of_leaf(&[8; 32]), None, "a storage value");
        assert_eq!(code_hash_of_leaf(&[0]), None);
    }
}
