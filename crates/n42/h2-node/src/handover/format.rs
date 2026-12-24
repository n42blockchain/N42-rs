// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The handover file's form.
//!
//! `handover.json` holds the fields of [`HandoverFile`]. Beside it lies one
//! file per block, `<block hash>-<length>.block`: the answer to a
//! `block_by_hash/1` request for that block, byte for byte (status 0, fork
//! digest, `varint ‖ framed snappy` of the block's RLP). The JSON names no
//! paths: a block file's name is made from its hash and its length.
//!
//! Every member of the JSON is required, `null` where a client records no such
//! thing. Only `halted_execution` is there or not: it names the block that the
//! execution layer of the sealed directory refused, and a reader that does not know
//! it refuses the file. A member that is missing, doubled or unknown is refused, and so is a
//! value in another spelling than the one written here (hex is lower case with
//! `0x`, a number is a decimal integer).
//!
//! `checksum` is the SHA-256 of the canonical form of all other members:
//! members sorted by name, no white space, integers in decimal. No string in
//! the file holds a character that JSON escapes.

use std::io::Read as _;
use std::path::{Path, PathBuf};

use alloy_primitives::{Bytes, B256};
use n42_h2_primitives::consensus::QuorumCertificate;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;

use super::{io, sha256, HandoverError};

/// The JSON's name.
pub const FILE_NAME: &str = "handover.json";
/// The value of `format`.
pub const FORMAT: &str = "n42-handover";
/// The version this build writes and reads.
pub const VERSION: u32 = 1;
/// The largest JSON read.
pub const MAX_JSON_BYTES: u64 = 256 * 1024;
/// The most blocks a file names.
pub const MAX_BLOCKS: usize = 64;
/// The most bytes all block files take together.
pub const MAX_TOTAL_BLOCK_BYTES: u64 = 1 << 30;
/// The most raw records a file names.
pub const MAX_RECORDS: usize = 32;
/// The longest free text (a name or a version).
const MAX_TEXT: usize = 64;

/// The largest block file read: a block of the chain's size bound, framed
/// (snappy's worst case, as the by-hash reader bounds it).
pub fn max_block_file_bytes() -> u64 {
    let block = n42_h2_net::max_block_chunk();
    block + block / 6 + 64
}

/// The signing domain of a certificate, as the file spells it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Domain {
    /// The first phase.
    Prepare,
    /// The second phase.
    Commit,
}

/// `handover.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HandoverFile {
    /// [`FORMAT`].
    pub format: String,
    /// [`VERSION`].
    pub version: u32,
    /// The chain id.
    pub chain_id: u64,
    /// The genesis hash.
    pub genesis_hash: B256,
    /// The epoch of the lock's view ([`super::Member::epoch`]).
    pub epoch: u64,
    /// The hash of the validator set ([`super::Member::validator_set_hash`]).
    pub validator_set_hash: B256,
    /// The member's index in the set.
    pub member_index: u32,
    /// The member's BLS public key, 48 bytes.
    pub public_key: Bytes,
    /// S: the highest view the key signed anything in. The writer takes the
    /// highest of all it records; a reader goes by this field alone.
    pub signed_up_to: u64,
    /// What S comes from, for a person to read.
    pub signed_parts: SignedParts,
    /// Every fixed record file the client keeps, those that are not there named
    /// too. The block journal is none of them: its blocks are under `blocks`.
    pub records: Vec<RecordHash>,
    /// L.
    pub lock: LockEntry,
    /// The highest commit whose place in the chain is known, `null` when nothing
    /// is committed yet.
    #[serde(deserialize_with = "required")]
    pub commit: Option<CommitEntry>,
    /// Where L's block is.
    pub lock_block: LockBlock,
    /// Whether `blocks` reach down to the commit.
    pub chain: ChainPart,
    /// The blocks above `commit` (above the genesis block without one), up to
    /// L's block, lowest first.
    pub blocks: Vec<BlockEntry>,
    /// The committed block on which the member has halted, left out where it has
    /// not.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub halted_execution: Option<HaltedOn>,
    /// Unix seconds.
    pub created_at: u64,
    /// The client that wrote the file.
    pub client: String,
    /// The version of its tool.
    pub tool_version: String,
    /// The checksum (see the module docs).
    pub checksum: B256,
}

/// The views S is the maximum of; `null` where the record does not keep one
/// by itself.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedParts {
    /// The highest view of a vote.
    #[serde(deserialize_with = "required")]
    pub vote: Option<u64>,
    /// The highest view of a commit vote.
    #[serde(deserialize_with = "required")]
    pub commit_vote: Option<u64>,
    /// The highest view of a Timeout.
    #[serde(deserialize_with = "required")]
    pub timeout: Option<u64>,
    /// The highest view of a block sealed by this key.
    #[serde(deserialize_with = "required")]
    pub proposal: Option<u64>,
    /// The vote floor.
    #[serde(deserialize_with = "required")]
    pub floor: Option<u64>,
    /// The last view entered.
    #[serde(deserialize_with = "required")]
    pub entered: Option<u64>,
}

impl SignedParts {
    /// Whether no signature of the key is named: a floor and a view entered
    /// are none.
    pub fn names_no_signature(&self) -> bool {
        [self.vote, self.commit_vote, self.timeout, self.proposal].iter().all(Option::is_none)
    }

    /// S.
    pub fn highest(&self) -> u64 {
        [self.vote, self.commit_vote, self.timeout, self.proposal, self.floor, self.entered]
            .into_iter()
            .flatten()
            .max()
            .unwrap_or(0)
    }
}

/// An `Option` whose member must be there, `null` or not.
fn required<'de, D: Deserializer<'de>, T: Deserialize<'de>>(from: D) -> Result<Option<T>, D::Error> {
    Option::deserialize(from)
}

/// A raw record of the sealed directory, for the second look.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordHash {
    /// Its name in the directory.
    pub name: String,
    /// Its length, `null` when there is no such file.
    #[serde(deserialize_with = "required")]
    pub len: Option<u64>,
    /// The SHA-256 of its bytes, `null` when there is no such file.
    #[serde(deserialize_with = "required")]
    pub sha256: Option<B256>,
}

/// A committed block that the execution layer of the sealed directory refused.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HaltedOn {
    /// The block.
    pub block: B256,
    /// Its height.
    pub height: u64,
    /// The commit certificate that names the block itself, in its H2 SSZ form;
    /// `null` when the member held none.
    #[serde(deserialize_with = "required")]
    pub qc: Option<Bytes>,
}

/// The highest known commit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommitEntry {
    /// The committed block.
    pub hash: B256,
    /// Its number, `null` where the sealed directory does not say.
    #[serde(deserialize_with = "required")]
    pub height: Option<u64>,
    /// The certificate's view.
    pub view: u64,
    /// The `CommitQC` in the H2 SSZ form.
    pub qc: Bytes,
}

/// Where the lock's block is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LockBlock {
    /// The last one of `blocks`.
    InFile,
    /// It is the block of `commit`.
    Committed,
    /// The sealed directory does not hold it.
    Missing,
}

/// How far down `blocks` reach.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChainPart {
    /// Down to the child of `commit`, or of the genesis block without one.
    Whole,
    /// Not that far: a block is missing, or the limits do not allow more.
    Part,
}

/// The lock.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LockEntry {
    /// The one domain it verifies in.
    pub domain: Domain,
    /// V: its view.
    pub view: u64,
    /// The certificate in the H2 SSZ form.
    pub qc: Bytes,
}

/// A block file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlockEntry {
    /// The block's number.
    pub number: u64,
    /// The block's hash.
    pub hash: B256,
    /// The length of its file.
    pub len: u64,
    /// The SHA-256 of its file.
    pub sha256: B256,
}

impl BlockEntry {
    /// The file's name: `<hash without 0x>-<length>.block`.
    pub fn file_name(&self) -> String {
        format!("{:x}-{}.block", self.hash, self.len)
    }
}

/// A handover file that has the right form. Nothing in it is verified yet
/// ([`Handover::verify`]).
#[derive(Debug, Clone)]
pub struct Handover {
    /// The directory of the JSON and the block files.
    pub(super) dir: PathBuf,
    /// The SHA-256 of the whole JSON, checksum and all.
    pub sha256: B256,
    /// The fields.
    pub file: HandoverFile,
}

impl Handover {
    /// Reads the JSON at `path`: its size, its form, its checksum, the limits
    /// on number and size of the blocks. No block file is opened.
    pub fn read(path: &Path) -> Result<Self, HandoverError> {
        let raw = read_regular(path, MAX_JSON_BYTES)?;
        let dir = match path.parent() {
            Some(dir) if !dir.as_os_str().is_empty() => dir.to_owned(),
            _ => PathBuf::from("."),
        };
        Ok(Self { dir, sha256: sha256(&raw), file: decode(&raw)? })
    }

    /// The bytes of a block file, checked for its length and its checksum.
    pub(super) fn block_file(&self, block: &BlockEntry) -> Result<Vec<u8>, HandoverError> {
        let path = self.dir.join(block.file_name());
        let raw = read_regular(&path, block.len.min(max_block_file_bytes()))?;
        let refuse = |reason: &str| HandoverError::Block { hash: block.hash, reason: reason.to_owned() };
        if raw.len() as u64 != block.len {
            return Err(refuse("the file does not have the length in its name"));
        }
        if sha256(&raw) != block.sha256 {
            return Err(refuse("the file does not match its checksum"));
        }
        Ok(raw)
    }
}

/// Reads a regular file of at most `limit` bytes. A link is refused: it could
/// lead out of the directory.
pub(super) fn read_regular(path: &Path, limit: u64) -> Result<Vec<u8>, HandoverError> {
    use std::os::unix::fs::OpenOptionsExt as _;
    // Non-blocking, so that a pipe put here cannot hold the reader.
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(io(path))?;
    let meta = file.metadata().map_err(io(path))?;
    let refuse = |reason: String| HandoverError::Format(format!("{}: {reason}", path.display()));
    if !meta.is_file() {
        return Err(refuse("not a regular file".to_owned()));
    }
    if meta.len() > limit {
        return Err(refuse(format!("{} bytes, over the limit of {limit}", meta.len())));
    }
    let mut raw = Vec::with_capacity(meta.len() as usize);
    // Bounded again: the file may grow after the check.
    file.take(limit + 1).read_to_end(&mut raw).map_err(io(path))?;
    if raw.len() as u64 > limit {
        return Err(refuse(format!("over the limit of {limit} bytes")));
    }
    Ok(raw)
}

/// The file's bytes, its checksum set.
pub(super) fn encode(file: &mut HandoverFile) -> Result<Vec<u8>, HandoverError> {
    let shape = |err: serde_json::Error| HandoverError::Format(err.to_string());
    file.checksum = checksum(&serde_json::to_value(&*file).map_err(shape)?)?;
    let mut out = serde_json::to_vec_pretty(file).map_err(shape)?;
    out.push(b'\n');
    // What this writes, every reader takes.
    decode(&out)?;
    Ok(out)
}

/// The strict decoder.
pub(super) fn decode(raw: &[u8]) -> Result<HandoverFile, HandoverError> {
    let refuse = |reason: String| HandoverError::Format(reason);
    let value: Value = serde_json::from_slice(raw).map_err(|err| refuse(err.to_string()))?;
    // Before the fields: another version may have others.
    if value.get("format").and_then(Value::as_str) != Some(FORMAT) {
        return Err(refuse(format!("`format` is not {FORMAT:?}")));
    }
    match value.get("version").and_then(Value::as_u64) {
        Some(version) if version == u64::from(VERSION) => {}
        version => return Err(refuse(format!("version {version:?} is not known here, only {VERSION}"))),
    }
    // From the bytes, not from `value`, which keeps the last of two members of
    // one name.
    let file: HandoverFile = serde_json::from_slice(raw).map_err(|err| refuse(err.to_string()))?;
    let written = serde_json::to_value(&file).map_err(|err| refuse(err.to_string()))?;
    if canonical(&value)? != canonical(&written)? {
        return Err(refuse("a value is not in the one spelling of this format".to_owned()));
    }
    if checksum(&value)? != file.checksum {
        return Err(refuse("the checksum does not match".to_owned()));
    }
    check_limits(&file)?;
    Ok(file)
}

fn check_limits(file: &HandoverFile) -> Result<(), HandoverError> {
    let refuse = |reason: String| Err(HandoverError::Format(reason));
    if file.public_key.len() != 48 {
        return refuse(format!("a public key of {} bytes", file.public_key.len()));
    }
    for (what, qc) in [("lock", Some(&file.lock.qc)), ("commit", file.commit.as_ref().map(|commit| &commit.qc))] {
        if let Some(len) = qc.map(|qc| qc.len())
            && (len == 0 || len > n42_h2_consensus::commit_qc_chain::MAX_QC_BYTES)
        {
            return refuse(format!("a {what} of {len} bytes"));
        }
    }
    if file.signed_up_to == 0 {
        return refuse("signed_up_to is 0: a file is for a key with a signature on record".to_owned());
    }
    if file.records.is_empty() || file.records.len() > MAX_RECORDS {
        return refuse(format!("{} records", file.records.len()));
    }
    if let Some(record) = file.records.iter().find(|record| record.len.is_some() != record.sha256.is_some()) {
        return refuse(format!("the record {} is half named", record.name));
    }
    let whole = match file.lock_block {
        LockBlock::InFile => !file.blocks.is_empty(),
        LockBlock::Committed => file.blocks.is_empty() && file.chain == ChainPart::Whole && file.commit.is_some(),
        LockBlock::Missing => file.blocks.is_empty() && file.chain == ChainPart::Part,
    };
    if !whole {
        return refuse(format!(
            "lock_block {:?} and chain {:?} do not fit {} blocks",
            file.lock_block,
            file.chain,
            file.blocks.len()
        ));
    }
    if file.blocks.len() > MAX_BLOCKS {
        return refuse(format!("{} blocks, at most {MAX_BLOCKS}", file.blocks.len()));
    }
    let limit = max_block_file_bytes();
    let mut total = 0u64;
    for block in &file.blocks {
        if block.len == 0 || block.len > limit {
            return refuse(format!("block {} of {} bytes, at most {limit}", block.hash, block.len));
        }
        total = total.saturating_add(block.len);
    }
    if total > MAX_TOTAL_BLOCK_BYTES {
        return refuse(format!("{total} bytes of blocks, at most {MAX_TOTAL_BLOCK_BYTES}"));
    }
    Ok(())
}

pub(super) fn checksum(value: &Value) -> Result<B256, HandoverError> {
    let mut value = value.clone();
    if let Value::Object(members) = &mut value {
        members.remove("checksum");
    }
    Ok(sha256(canonical(&value)?.as_bytes()))
}

/// The canonical form the checksum is over.
fn canonical(value: &Value) -> Result<String, HandoverError> {
    fn write(value: &Value, out: &mut String) -> Result<(), String> {
        match value {
            Value::Null => out.push_str("null"),
            Value::Number(number) if number.is_u64() => out.push_str(&number.to_string()),
            Value::String(text) => write_text(text, out)?,
            Value::Array(items) => {
                out.push('[');
                for (at, item) in items.iter().enumerate() {
                    if at > 0 {
                        out.push(',');
                    }
                    write(item, out)?;
                }
                out.push(']');
            }
            Value::Object(members) => {
                let mut names: Vec<&String> = members.keys().collect();
                names.sort_unstable();
                out.push('{');
                for (at, name) in names.into_iter().enumerate() {
                    if at > 0 {
                        out.push(',');
                    }
                    write_text(name, out)?;
                    out.push(':');
                    write(&members[name], out)?;
                }
                out.push('}');
            }
            Value::Bool(_) | Value::Number(_) => return Err(format!("{value} is no value of this format")),
        }
        Ok(())
    }
    fn write_text(text: &str, out: &mut String) -> Result<(), String> {
        let plain = |byte: u8| byte.is_ascii_alphanumeric() || b"._+-".contains(&byte);
        if !text.bytes().all(plain) || (text.len() > MAX_TEXT && !text.starts_with("0x")) {
            return Err("a text with other characters than A-Z a-z 0-9 . _ + -, or a too long one".to_owned());
        }
        out.push('"');
        out.push_str(text);
        out.push('"');
        Ok(())
    }
    let mut out = String::new();
    write(value, &mut out).map_err(HandoverError::Format)?;
    Ok(out)
}

/// A certificate in the H2 SSZ form.
pub(crate) fn encode_qc(qc: &QuorumCertificate) -> Result<Bytes, String> {
    let wire = n42_h2_consensus::wire_bridge::qc_to_wire(qc).map_err(|err| err.to_string())?;
    n42_h2_wire::h2_wire::encode_h2_qc(&wire).map(Bytes::from).map_err(|err| err.to_string())
}

/// A certificate of a set of `members`, in the one spelling [`encode_qc`]
/// writes.
pub(crate) fn decode_qc(raw: &[u8], members: u32) -> Result<QuorumCertificate, String> {
    let wire = n42_h2_wire::h2_wire::decode_h2_qc(raw).map_err(|err| err.to_string())?;
    let qc = n42_h2_consensus::wire_bridge::qc_to_engine(&wire, members as usize, "handover lock").map_err(|err| err.to_string())?;
    if encode_qc(&qc)?.as_ref() != raw {
        return Err("not in the canonical form".to_owned());
    }
    Ok(qc)
}
