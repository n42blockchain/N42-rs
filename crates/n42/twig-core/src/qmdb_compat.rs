//! QMDB split-commitment compatibility core.
//!
//! gov5 QMDB freezes an appended leaf forever. Updates and deletes only alter
//! the twig's active bitmap, and a twig commits `hash(leaf_root, bits_root)`.
//! The existing [`crate::TwigTree`] intentionally predates that representation
//! and nulls inactive leaves, so it must not be used to import replay-v2 QMDB
//! state. This small, isolated core is the compatibility baseline.

use std::io::Read;

use crate::entry_store::{Entries, SlotContent, SlotRef};
use crate::qmdb_ops::LeafOps;
pub use crate::qmdb_ops::QmdbOps;
use crate::{Hash, NULL_HASH, TWIG_HEIGHT, TWIG_SIZE, hash_leaf, hash_node, null_level};

const BITS_PREFIX: u8 = 0x03;
const BITS_BYTES: usize = TWIG_SIZE / 8;
const PROOF_CODEC_VERSION: u8 = 0x02;
const MAX_UPPER_PATH: usize = 64;
const PORTABLE_SNAPSHOT_MAGIC: &[u8; 8] = b"N42QMDB\x01";
const PORTABLE_SNAPSHOT_DIGEST_SIZE: usize = 32;
const PORTABLE_SNAPSHOT_HEADER_SIZE: usize = 8 + 8 + 32 + 8 + 32 + 32 + 8 + 8;
const PORTABLE_SNAPSHOT_ENTRY_SIZE: usize = 8 + 1 + 32 + 4;
const MAX_PORTABLE_VALUE_SIZE: usize = 16 << 20;

mod apply_fast;
pub use apply_fast::{apply_fast, apply_fast_runs, set_apply_fast_on_this_thread};
pub(crate) use apply_fast::ApplyPrep;
mod portable_stream;
mod portable_v2;
#[cfg(test)]
mod cp1_vectors;
pub use portable_stream::{import_portable_stream, remove_entry_files, PortableStreamImport, PortableStreamStats};
pub use portable_v2::{
    PortableFormat, QmdbPortableTree, PORTABLE_KIND_DEAD, PORTABLE_KIND_DEAD_TWIG, PORTABLE_KIND_LIVE,
    PORTABLE_KIND_TOMBSTONE, PORTABLE_SNAPSHOT_MAGIC_V2,
};
use portable_v2::check_dead_twig_run;

/// Keccak-256 of empty bytecode. gov5 treats both this value and zero as an empty code hash when
/// serializing a QMDB account leaf.
pub const GOV5_EMPTY_CODE_HASH: Hash = [
    0xc5, 0xd2, 0x46, 0x01, 0x86, 0xf7, 0x23, 0x3c, 0x92, 0x7e, 0x7d, 0xb2, 0xdc, 0xc7, 0x03, 0xc0,
    0xe5, 0x00, 0xb6, 0x53, 0xca, 0x82, 0x27, 0x3b, 0x7b, 0xfa, 0xd8, 0x04, 0x5d, 0x85, 0xa4, 0x70,
];

/// gov5 QMDB account key: `Blake3(address)` with no domain prefix.
pub fn gov5_account_key(address: &[u8; 20]) -> Hash {
    *blake3::hash(address).as_bytes()
}

/// gov5 QMDB storage key: `Blake3(address || slot)` with no domain prefix.
pub fn gov5_storage_key(address: &[u8; 20], slot: &[u8; 32]) -> Hash {
    let mut input = [0_u8; 52];
    input[..20].copy_from_slice(address);
    input[20..].copy_from_slice(slot);
    *blake3::hash(&input).as_bytes()
}

/// Exact gov5 `StateAccount.MarshalV2` leaf encoding.
///
/// The balance must be a 32-byte big-endian integer. Non-zero nonce uses unsigned LEB128;
/// non-zero balance uses a one-byte length followed by minimal big-endian bytes; non-empty code
/// hash is stored verbatim. The first byte is the presence bitmap (nonce=1, balance=2, code=8).
pub fn encode_gov5_account_value(nonce: u64, balance: &[u8; 32], code_hash: &Hash) -> Vec<u8> {
    let mut value = Vec::with_capacity(gov5_account_value_len(nonce, balance, code_hash));
    encode_gov5_account_value_into(&mut value, nonce, balance, code_hash);
    value
}

/// An upper bound on [`encode_gov5_account_value`]'s length (exact but for
/// the nonce, counted at its longest).
fn gov5_account_value_len(nonce: u64, balance: &[u8; 32], code_hash: &Hash) -> usize {
    let balance_start = balance.iter().position(|byte| *byte != 0);
    let has_code = *code_hash != NULL_HASH && *code_hash != GOV5_EMPTY_CODE_HASH;
    1 + if nonce == 0 { 0 } else { 10 }
        + balance_start.map_or(0, |start| 1 + balance.len() - start)
        + if has_code { 32 } else { 0 }
}

/// [`encode_gov5_account_value`] appended to `out` -- a block's value arena
/// ([`QmdbOps::push_with`]) -- instead of a buffer of its own.
pub fn encode_gov5_account_value_into(out: &mut Vec<u8>, nonce: u64, balance: &[u8; 32], code_hash: &Hash) {
    let balance_start = balance.iter().position(|byte| *byte != 0);
    let has_code = *code_hash != NULL_HASH && *code_hash != GOV5_EMPTY_CODE_HASH;
    let head = out.len();
    out.push(0);
    let mut present = 0u8;
    if nonce != 0 {
        present |= 1;
        let mut remaining = nonce;
        while remaining >= 0x80 {
            out.push((remaining as u8) | 0x80);
            remaining >>= 7;
        }
        out.push(remaining as u8);
    }
    if let Some(start) = balance_start {
        present |= 2;
        out.push((balance.len() - start) as u8);
        out.extend_from_slice(&balance[start..]);
    }
    if has_code {
        present |= 8;
        out.extend_from_slice(code_hash);
    }
    if let Some(byte) = out.get_mut(head) {
        *byte = present;
    }
}

/// A gov5 `StateAccount.MarshalV2` leaf, decoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Gov5AccountValue {
    /// The nonce.
    pub nonce: u64,
    /// The balance, 32 bytes big-endian.
    pub balance: [u8; 32],
    /// The code hash; `None` for an account without code.
    pub code_hash: Option<Hash>,
}

/// Decodes [`encode_gov5_account_value`]'s output. Strict: `None` unless
/// the bytes are exactly what the encoder writes for the decoded fields (no
/// unknown presence bit, minimal nonce and balance, no trailing bytes, no
/// empty code hash written out).
pub fn decode_gov5_account_value(value: &[u8]) -> Option<Gov5AccountValue> {
    let (&present, mut rest) = value.split_first()?;
    if present & !0b1011 != 0 {
        return None;
    }
    let mut nonce = 0u64;
    if present & 1 != 0 {
        let mut shift = 0u32;
        loop {
            let (&byte, tail) = rest.split_first()?;
            rest = tail;
            if shift > 63 || (shift == 63 && byte > 1) {
                return None;
            }
            nonce |= u64::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                break;
            }
            shift += 7;
        }
    }
    let mut balance = [0u8; 32];
    if present & 2 != 0 {
        let (&len, tail) = rest.split_first()?;
        let len = len as usize;
        if len > 32 || tail.len() < len {
            return None;
        }
        balance[32 - len..].copy_from_slice(&tail[..len]);
        rest = &tail[len..];
    }
    let mut code_hash = None;
    if present & 8 != 0 {
        if rest.len() < 32 {
            return None;
        }
        let mut hash = [0u8; 32];
        hash.copy_from_slice(&rest[..32]);
        code_hash = Some(hash);
        rest = &rest[32..];
    }
    if !rest.is_empty() {
        return None;
    }
    let decoded = Gov5AccountValue { nonce, balance, code_hash };
    (encode_gov5_account_value(nonce, &balance, &code_hash.unwrap_or(NULL_HASH)) == value).then_some(decoded)
}

/// One deterministic QMDB mutation. `None` deactivates the current live slot for `key`.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct QmdbOperation {
    pub key: Hash,
    pub value: Option<Vec<u8>>,
}

#[derive(Debug, Clone, thiserror::Error, PartialEq, Eq)]
pub enum QmdbOperationError {
    #[error("QMDB block mutation contains duplicate key {0:?}")]
    DuplicateKey(Hash),
    /// The entry file could not be written.
    #[error("QMDB entry store: {0}")]
    Store(String),
    /// The key index refused the block's keys (a shard full) after the
    /// apply began writing.
    #[error("QMDB key index: {0}")]
    Index(String),
}

/// One slot of a [`QmdbSnapshot`].
///
/// A dead slot of a compacted twig (`docs/QMDB_COMPACTION_DESIGN.md` 3.2)
/// has no payload: `leaf_hash` carries its leaf hash, `key` is the null hash
/// and `value` is empty, which is enough for [`QmdbCompatTree::from_snapshot`]
/// to rebuild the same root. Such an entry has no place in the serialized
/// layout (key, value, active -- the one heap checkpoints and deltas have
/// always used): serializing it is an error rather than a silent loss of the
/// hash, and the field is never read back.
#[derive(Debug, Clone, serde::Deserialize, PartialEq, Eq)]
pub struct QmdbEntrySnapshot {
    pub key: Hash,
    pub value: Vec<u8>,
    pub active: bool,
    /// The leaf hash of a hash-only slot; `None` for a slot with its payload.
    #[serde(skip_deserializing)]
    pub leaf_hash: Option<Hash>,
}

impl QmdbEntrySnapshot {
    /// A slot with its payload.
    pub const fn new(key: Hash, value: Vec<u8>, active: bool) -> Self {
        Self { key, value, active, leaf_hash: None }
    }
}

impl serde::Serialize for QmdbEntrySnapshot {
    /// The derived layout of `{ key, value, active }`, byte for byte; a
    /// hash-only slot is refused.
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::{Error, SerializeStruct};
        if self.leaf_hash.is_some() {
            return Err(S::Error::custom(
                "a hash-only QMDB slot (a compacted twig's dead slot) has no serialized form",
            ));
        }
        let mut state = serializer.serialize_struct("QmdbEntrySnapshot", 3)?;
        state.serialize_field("key", &self.key)?;
        state.serialize_field("value", &self.value)?;
        state.serialize_field("active", &self.active)?;
        state.end()
    }
}

/// Portable, positional QMDB state. Every slot below `next_slot` must be
/// present, including dead slots: their frozen leaves are consensus-relevant.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct QmdbSnapshot {
    pub next_slot: u64,
    pub entries: Vec<QmdbEntrySnapshot>,
    /// Full twigs, wholly dead, that keep only their leaf root (twig id,
    /// leaf root), ascending: a kind-3 import of the tombstone portable
    /// snapshot (`docs/QMDB_COMPACTION_DESIGN.md` section 6). Their slots'
    /// entries are hash-only placeholders (a null leaf hash) that nothing
    /// hashes. Like a hash-only entry it has no serialized form: the heap
    /// checkpoint layout is unchanged, and a heap node never holds one.
    #[serde(skip)]
    pub dead_twigs: Vec<(u64, Hash)>,
}

impl QmdbSnapshot {
    /// The first slot that keeps only its leaf hash, if any. A tree with
    /// one cannot be exported as a v1 portable snapshot, whose verifier
    /// hashes every slot's key and value (`docs/QMDB_COMPACTION_DESIGN.md`
    /// 3.2, the 2026-10-28 consequence).
    pub fn first_hash_only_slot(&self) -> Option<u64> {
        self.entries.iter().position(|entry| entry.leaf_hash.is_some()).map(|slot| slot as u64)
    }
}

/// The position-tagged form of gov5's `qmdb.SlotEntry`. This is the direct
/// importer boundary for a replay-v2 exporter: slot position is consensus
/// data, not an implementation detail.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct QmdbSlotEntry {
    pub slot: u64,
    pub key: Hash,
    pub value: Vec<u8>,
    pub active: bool,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct QmdbSlotSnapshot {
    pub next_slot: u64,
    pub entries: Vec<QmdbSlotEntry>,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum QmdbSnapshotError {
    #[error("QMDB snapshot has {entries} entries but next_slot is {next_slot}")]
    NonPositional { entries: usize, next_slot: u64 },
    #[error("QMDB snapshot has duplicate active key {0:?}")]
    DuplicateActiveKey(Hash),
    #[error("QMDB slot log is not contiguous: expected slot {expected}, got {got}")]
    NonContiguousSlotLog { expected: u64, got: u64 },
    /// A slot that keeps only its leaf hash is marked live: only a dead
    /// slot of a compacted twig drops its payload.
    #[error("QMDB slot {slot} is live but keeps only its leaf hash")]
    ActiveHashOnly { slot: u64 },
    /// A root-only twig that is not full, or one of whose slots is live
    /// or keeps a payload.
    #[error("QMDB twig {twig} is root-only but not a full twig of dead hash-only slots")]
    InvalidDeadTwig { twig: u64 },
    /// The entry file could not be opened or read.
    #[error("QMDB entry file: {0}")]
    EntryFile(String),
    /// The key index refused a key (a shard full).
    #[error("QMDB key index: {0}")]
    Index(String),
}

/// Cross-client QMDB bootstrap metadata plus its complete positional slot log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QmdbPortableSnapshot {
    pub chain_id: u64,
    pub genesis_hash: Hash,
    pub block_number: u64,
    pub block_hash: Hash,
    pub root: Hash,
    pub slots: QmdbSlotSnapshot,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum QmdbPortableError {
    #[error("QMDB portable snapshot I/O failed: {0}")]
    Io(String),
    #[error("QMDB portable snapshot is truncated")]
    Truncated,
    #[error("unsupported QMDB portable snapshot version")]
    UnsupportedVersion,
    #[error("QMDB portable snapshot content hash mismatch")]
    ContentHashMismatch,
    #[error("QMDB portable snapshot has {entries} entries but next slot is {next_slot}")]
    NonPositional { entries: u64, next_slot: u64 },
    #[error("QMDB portable slot log is not contiguous: expected {expected}, got {got}")]
    NonContiguousSlotLog { expected: u64, got: u64 },
    #[error("QMDB portable slot {slot} has invalid active flag {flag}")]
    InvalidActiveFlag { slot: u64, flag: u8 },
    #[error("QMDB portable slot {slot} value is too large: {size}")]
    ValueTooLarge { slot: u64, size: usize },
    #[error("QMDB portable snapshot has {0} trailing bytes")]
    TrailingBytes(usize),
    #[error("QMDB portable snapshot chain id {got} does not equal expected {expected}")]
    WrongChainId { expected: u64, got: u64 },
    #[error("QMDB portable snapshot genesis hash does not match the expected chain")]
    WrongGenesisHash,
    #[error("QMDB portable snapshot root does not match its positional slot log")]
    RootMismatch,
    /// A v2 record kind outside 0-3.
    #[error("QMDB portable slot {slot} has invalid record kind {kind}")]
    InvalidRecordKind { slot: u64, kind: u8 },
    /// A kind-3 run that does not cover one whole twig from its first slot.
    #[error("QMDB portable whole-dead-twig run at slot {slot} of {count} slots does not cover exactly one twig from its start")]
    MisalignedDeadTwig { slot: u64, count: u64 },
    /// The header's `tombstones` disagrees with the records of kind 2 and 3.
    #[error("QMDB portable snapshot header claims {header} tombstone records, the stream has {records}")]
    TombstoneCount { header: u64, records: u64 },
    /// A v1 snapshot was asked of slots one of which keeps only its leaf hash.
    #[error("QMDB slot {slot} keeps only its leaf hash: a v1 portable snapshot needs every slot's key and value")]
    HashOnlySlot { slot: u64 },
    /// A live slot keeps only its leaf hash; only dead slots may drop their payload.
    #[error("QMDB slot {slot} is live but keeps only its leaf hash")]
    ActiveTombstone { slot: u64 },
}

/// Result of a bounded-memory streaming verification. Only one 2048-leaf twig
/// and the compact upper-root list are retained, regardless of replay length.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QmdbPortableVerification {
    /// Which layout the stream was in (its magic).
    pub format: PortableFormat,
    pub chain_id: u64,
    pub genesis_hash: Hash,
    pub block_number: u64,
    pub block_hash: Hash,
    pub root: Hash,
    pub next_slot: u64,
    pub live_count: u64,
    /// Records of kind 2 and 3 (always 0 for v1).
    pub tombstones: u64,
}

/// Verify a portable snapshot from a stream without materializing its values or
/// full append log. This is the full-replay observer path: peak tree memory is
/// one twig plus one 32-byte root per historical twig.
///
/// Both layouts are accepted, told apart by the magic: v1 (`N42QMDB\x01`,
/// every slot with its payload) and the tombstone layout
/// ([`PortableFormat::V2`], `docs/QMDB_COMPACTION_DESIGN.md` section 6),
/// whose dead slots may carry only their leaf hash (kind 2) and whose
/// wholly dead twigs may carry only their leaf root (kind 3).
pub fn verify_portable_stream<R: Read>(
    reader: R,
    expected_chain_id: u64,
    expected_genesis_hash: &Hash,
) -> Result<QmdbPortableVerification, QmdbPortableError> {
    verify_portable_stream_with(reader, expected_chain_id, expected_genesis_hash, |_, _| {})
}

/// [`verify_portable_stream`], handing every live slot's key and value to
/// `on_live` as it is read (before the stream is authenticated: a caller
/// uses what it collected only once this returns `Ok`).
pub fn verify_portable_stream_with<R: Read>(
    reader: R,
    expected_chain_id: u64,
    expected_genesis_hash: &Hash,
    mut on_live: impl FnMut(&Hash, &[u8]),
) -> Result<QmdbPortableVerification, QmdbPortableError> {
    let mut reader = PortableHashingReader::new(reader);
    let format = PortableFormat::of_magic(&reader.array::<8>()?).ok_or(QmdbPortableError::UnsupportedVersion)?;
    let chain_id = u64::from_le_bytes(reader.array()?);
    if chain_id != expected_chain_id {
        return Err(QmdbPortableError::WrongChainId {
            expected: expected_chain_id,
            got: chain_id,
        });
    }
    let genesis_hash = reader.array()?;
    if genesis_hash != *expected_genesis_hash {
        return Err(QmdbPortableError::WrongGenesisHash);
    }
    let block_number = u64::from_le_bytes(reader.array()?);
    let block_hash = reader.array()?;
    let claimed_root = reader.array()?;
    let next_slot = u64::from_le_bytes(reader.array()?);
    let entry_count = u64::from_le_bytes(reader.array()?);
    if entry_count != next_slot {
        return Err(QmdbPortableError::NonPositional {
            entries: entry_count,
            next_slot,
        });
    }
    let claimed_tombstones = match format {
        PortableFormat::V1 => 0,
        PortableFormat::V2 => u64::from_le_bytes(reader.array()?),
    };

    let nulls = null_level();
    let mut current_twig = (next_slot > 0).then(|| Twig::new(&nulls));
    // Grow `twig_roots` on demand: `next_slot` is attacker-controlled header data
    // (the `entry_count == next_slot` guard above is also attacker-controlled), so
    // reserving `next_slot / TWIG_SIZE` up front would let a 1-byte lie force a
    // multi-GB reservation before a single entry is validated. `push` amortizes.
    let mut twig_roots: Vec<Hash> = Vec::new();
    let mut live_count = 0_u64;
    let mut tombstones = 0_u64;
    let mut value = Vec::new();
    let mut expected = 0_u64;
    while expected < entry_count {
        let slot = u64::from_le_bytes(reader.array()?);
        if slot != expected {
            return Err(QmdbPortableError::NonContiguousSlotLog {
                expected,
                got: slot,
            });
        }
        let kind = reader.array::<1>()?[0];
        let local = slot as usize % TWIG_SIZE;
        let (leaf, active) = match (format, kind) {
            (_, PORTABLE_KIND_DEAD | PORTABLE_KIND_LIVE) => {
                let key = reader.array()?;
                let value_len = u32::from_le_bytes(reader.array()?) as usize;
                if value_len > MAX_PORTABLE_VALUE_SIZE {
                    return Err(QmdbPortableError::ValueTooLarge {
                        slot,
                        size: value_len,
                    });
                }
                reader.fill_vec(&mut value, value_len)?;
                if kind == PORTABLE_KIND_LIVE {
                    on_live(&key, &value);
                }
                (hash_leaf(&key, &value), kind == PORTABLE_KIND_LIVE)
            }
            (PortableFormat::V2, PORTABLE_KIND_TOMBSTONE) => {
                tombstones += 1;
                (reader.array()?, false)
            }
            (PortableFormat::V2, PORTABLE_KIND_DEAD_TWIG) => {
                let count = u16::from_le_bytes(reader.array()?) as u64;
                let leaf_root: Hash = reader.array()?;
                check_dead_twig_run(slot, count, entry_count)?;
                tombstones += 1;
                // The twig's leaves are committed by `leaf_root` alone and
                // its bits are all clear. `current_twig` is untouched: still
                // the fresh twig the next record starts.
                twig_roots.push(hash_node(&leaf_root, &hash_bits(&[0; BITS_BYTES])));
                expected += count;
                continue;
            }
            (PortableFormat::V1, flag) => return Err(QmdbPortableError::InvalidActiveFlag { slot, flag }),
            (PortableFormat::V2, kind) => return Err(QmdbPortableError::InvalidRecordKind { slot, kind }),
        };
        let twig = current_twig
            .as_mut()
            .expect("a non-empty stream always has a current twig");
        twig.set_leaf_unchecked(local, leaf);
        if active {
            twig.bits[local / 8] |= 1 << (local % 8);
            live_count += 1;
        }
        if local + 1 == TWIG_SIZE {
            twig.recompute();
            twig_roots.push(twig.root);
            if expected + 1 < entry_count {
                current_twig = Some(Twig::new(&nulls));
            }
        }
        expected += 1;
    }
    if next_slot > 0 && !(next_slot as usize).is_multiple_of(TWIG_SIZE) {
        let twig = current_twig
            .as_mut()
            .expect("a partial final twig is present");
        twig.recompute();
        twig_roots.push(twig.root);
    }
    reader.finish()?;
    if tombstones != claimed_tombstones {
        return Err(QmdbPortableError::TombstoneCount { header: claimed_tombstones, records: tombstones });
    }

    let root = fold_portable_twig_roots(&twig_roots);
    if root != claimed_root {
        return Err(QmdbPortableError::RootMismatch);
    }
    Ok(QmdbPortableVerification {
        format,
        chain_id,
        genesis_hash,
        block_number,
        block_hash,
        root,
        next_slot,
        live_count,
        tombstones,
    })
}

fn fold_portable_twig_roots(twig_roots: &[Hash]) -> Hash {
    if twig_roots.is_empty() {
        return NULL_HASH;
    }
    let capacity = twig_roots.len().next_power_of_two();
    let mut upper = vec![NULL_HASH; capacity * 2];
    upper[capacity..capacity + twig_roots.len()].copy_from_slice(twig_roots);
    for index in (1..capacity).rev() {
        upper[index] = hash_node(&upper[index * 2], &upper[index * 2 + 1]);
    }
    upper[1]
}

struct PortableHashingReader<R> {
    inner: R,
    hasher: blake3::Hasher,
}

impl<R: Read> PortableHashingReader<R> {
    fn new(inner: R) -> Self {
        Self {
            inner,
            hasher: blake3::Hasher::new(),
        }
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], QmdbPortableError> {
        let mut out = [0_u8; N];
        self.inner.read_exact(&mut out).map_err(portable_io_error)?;
        self.hasher.update(&out);
        Ok(out)
    }

    fn fill_vec(&mut self, out: &mut Vec<u8>, len: usize) -> Result<(), QmdbPortableError> {
        out.resize(len, 0);
        self.inner.read_exact(out).map_err(portable_io_error)?;
        self.hasher.update(out);
        Ok(())
    }

    fn finish(mut self) -> Result<(), QmdbPortableError> {
        let mut claimed_digest = [0_u8; PORTABLE_SNAPSHOT_DIGEST_SIZE];
        self.inner
            .read_exact(&mut claimed_digest)
            .map_err(portable_io_error)?;
        if self.hasher.finalize().as_bytes() != &claimed_digest {
            return Err(QmdbPortableError::ContentHashMismatch);
        }
        let mut trailing = [0_u8; 1];
        match self.inner.read(&mut trailing) {
            Ok(0) => Ok(()),
            Ok(size) => Err(QmdbPortableError::TrailingBytes(size)),
            Err(error) => Err(portable_io_error(error)),
        }
    }
}

fn portable_io_error(error: std::io::Error) -> QmdbPortableError {
    if error.kind() == std::io::ErrorKind::UnexpectedEof {
        QmdbPortableError::Truncated
    } else {
        QmdbPortableError::Io(error.to_string())
    }
}

impl QmdbPortableSnapshot {
    /// Encode the portable v1 layout shared with gov5. The final Blake3 digest
    /// authenticates every preceding byte, including chain/checkpoint identity.
    pub fn encode(&self) -> Result<Vec<u8>, QmdbPortableError> {
        self.validate_positions()?;
        let mut capacity = PORTABLE_SNAPSHOT_HEADER_SIZE + PORTABLE_SNAPSHOT_DIGEST_SIZE;
        for entry in &self.slots.entries {
            if entry.value.len() > MAX_PORTABLE_VALUE_SIZE {
                return Err(QmdbPortableError::ValueTooLarge {
                    slot: entry.slot,
                    size: entry.value.len(),
                });
            }
            capacity += PORTABLE_SNAPSHOT_ENTRY_SIZE + entry.value.len();
        }
        let mut out = Vec::with_capacity(capacity);
        out.extend_from_slice(PORTABLE_SNAPSHOT_MAGIC);
        out.extend_from_slice(&self.chain_id.to_le_bytes());
        out.extend_from_slice(&self.genesis_hash);
        out.extend_from_slice(&self.block_number.to_le_bytes());
        out.extend_from_slice(&self.block_hash);
        out.extend_from_slice(&self.root);
        out.extend_from_slice(&self.slots.next_slot.to_le_bytes());
        out.extend_from_slice(&(self.slots.entries.len() as u64).to_le_bytes());
        for entry in &self.slots.entries {
            out.extend_from_slice(&entry.slot.to_le_bytes());
            out.push(u8::from(entry.active));
            out.extend_from_slice(&entry.key);
            out.extend_from_slice(&(entry.value.len() as u32).to_le_bytes());
            out.extend_from_slice(&entry.value);
        }
        let digest = blake3::hash(&out);
        out.extend_from_slice(digest.as_bytes());
        Ok(out)
    }

    /// Decode and authenticate a portable v1 snapshot. Root and chain identity
    /// are checked separately by [`Self::verify_and_build`].
    pub fn decode(encoded: &[u8]) -> Result<Self, QmdbPortableError> {
        if encoded.len() < PORTABLE_SNAPSHOT_HEADER_SIZE + PORTABLE_SNAPSHOT_DIGEST_SIZE {
            return Err(QmdbPortableError::Truncated);
        }
        let payload_len = encoded.len() - PORTABLE_SNAPSHOT_DIGEST_SIZE;
        let (payload, claimed_digest) = encoded.split_at(payload_len);
        if blake3::hash(payload).as_bytes() != claimed_digest {
            return Err(QmdbPortableError::ContentHashMismatch);
        }
        let mut reader = PortableReader::new(payload);
        if reader.take(PORTABLE_SNAPSHOT_MAGIC.len())? != PORTABLE_SNAPSHOT_MAGIC {
            return Err(QmdbPortableError::UnsupportedVersion);
        }
        let chain_id = reader.u64()?;
        let genesis_hash = reader.hash()?;
        let block_number = reader.u64()?;
        let block_hash = reader.hash()?;
        let root = reader.hash()?;
        let next_slot = reader.u64()?;
        let entry_count = reader.u64()?;
        if entry_count != next_slot {
            return Err(QmdbPortableError::NonPositional {
                entries: entry_count,
                next_slot,
            });
        }
        if entry_count > (reader.remaining() / PORTABLE_SNAPSHOT_ENTRY_SIZE) as u64 {
            return Err(QmdbPortableError::Truncated);
        }
        let entry_capacity =
            usize::try_from(entry_count).map_err(|_| QmdbPortableError::Truncated)?;
        let mut entries = Vec::with_capacity(entry_capacity);
        for expected in 0..entry_count {
            let slot = reader.u64()?;
            if slot != expected {
                return Err(QmdbPortableError::NonContiguousSlotLog {
                    expected,
                    got: slot,
                });
            }
            let flag = reader.byte()?;
            if flag > 1 {
                return Err(QmdbPortableError::InvalidActiveFlag { slot, flag });
            }
            let key = reader.hash()?;
            let value_len = reader.u32()? as usize;
            if value_len > MAX_PORTABLE_VALUE_SIZE {
                return Err(QmdbPortableError::ValueTooLarge {
                    slot,
                    size: value_len,
                });
            }
            let value = reader.take(value_len)?.to_vec();
            entries.push(QmdbSlotEntry {
                slot,
                key,
                value,
                active: flag == 1,
            });
        }
        if reader.remaining() != 0 {
            return Err(QmdbPortableError::TrailingBytes(reader.remaining()));
        }
        Ok(Self {
            chain_id,
            genesis_hash,
            block_number,
            block_hash,
            root,
            slots: QmdbSlotSnapshot { next_slot, entries },
        })
    }

    /// Enforce chain identity and rebuild the split commitment from every slot.
    pub fn verify_and_build(
        &self,
        expected_chain_id: u64,
        expected_genesis_hash: &Hash,
    ) -> Result<QmdbCompatTree, QmdbPortableError> {
        if self.chain_id != expected_chain_id {
            return Err(QmdbPortableError::WrongChainId {
                expected: expected_chain_id,
                got: self.chain_id,
            });
        }
        if self.genesis_hash != *expected_genesis_hash {
            return Err(QmdbPortableError::WrongGenesisHash);
        }
        let tree =
            QmdbCompatTree::from_slot_snapshot(&self.slots).map_err(|error| match error {
                QmdbSnapshotError::NonPositional { entries, next_slot } => {
                    QmdbPortableError::NonPositional {
                        entries: entries as u64,
                        next_slot,
                    }
                }
                QmdbSnapshotError::NonContiguousSlotLog { expected, got } => {
                    QmdbPortableError::NonContiguousSlotLog { expected, got }
                }
                QmdbSnapshotError::DuplicateActiveKey(_) => QmdbPortableError::RootMismatch,
                // A slot snapshot carries every payload; unreachable in practice.
                QmdbSnapshotError::ActiveHashOnly { .. } => QmdbPortableError::RootMismatch,
                QmdbSnapshotError::InvalidDeadTwig { .. } => QmdbPortableError::RootMismatch,
                // A slot snapshot is built in the heap; the entry file is not
                // involved, so this arm is unreachable in practice.
                QmdbSnapshotError::EntryFile(_) => QmdbPortableError::RootMismatch,
                // A full key-index shard while replaying the slot log: the
                // snapshot cannot be loaded on this process, which is a
                // resource failure rather than a content mismatch.
                QmdbSnapshotError::Index(reason) => {
                    QmdbPortableError::Io(format!("key index: {reason}"))
                }
            })?;
        if tree.root() != self.root {
            return Err(QmdbPortableError::RootMismatch);
        }
        Ok(tree)
    }

    fn validate_positions(&self) -> Result<(), QmdbPortableError> {
        if self.slots.next_slot != self.slots.entries.len() as u64 {
            return Err(QmdbPortableError::NonPositional {
                entries: self.slots.entries.len() as u64,
                next_slot: self.slots.next_slot,
            });
        }
        for (expected, entry) in self.slots.entries.iter().enumerate() {
            if entry.slot != expected as u64 {
                return Err(QmdbPortableError::NonContiguousSlotLog {
                    expected: expected as u64,
                    got: entry.slot,
                });
            }
        }
        Ok(())
    }
}

struct PortableReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> PortableReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.data.len() - self.pos
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], QmdbPortableError> {
        let end = self
            .pos
            .checked_add(len)
            .filter(|end| *end <= self.data.len())
            .ok_or(QmdbPortableError::Truncated)?;
        let out = &self.data[self.pos..end];
        self.pos = end;
        Ok(out)
    }

    fn byte(&mut self) -> Result<u8, QmdbPortableError> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, QmdbPortableError> {
        let mut bytes = [0_u8; 2];
        bytes.copy_from_slice(self.take(2)?);
        Ok(u16::from_le_bytes(bytes))
    }

    fn u32(&mut self) -> Result<u32, QmdbPortableError> {
        let mut bytes = [0_u8; 4];
        bytes.copy_from_slice(self.take(4)?);
        Ok(u32::from_le_bytes(bytes))
    }

    fn u64(&mut self) -> Result<u64, QmdbPortableError> {
        let mut bytes = [0_u8; 8];
        bytes.copy_from_slice(self.take(8)?);
        Ok(u64::from_le_bytes(bytes))
    }

    fn hash(&mut self) -> Result<Hash, QmdbPortableError> {
        let mut hash = [0_u8; 32];
        hash.copy_from_slice(self.take(32)?);
        Ok(hash)
    }
}

/// A gov5 QMDB v2 membership proof.  Its byte encoding is deliberately kept
/// separate from the legacy [`crate::TwigProof`]: QMDB commits a frozen leaf
/// tree plus an active-bits root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QmdbProof {
    pub key: Hash,
    pub value: Vec<u8>,
    pub slot: u64,
    pub twig_path: [Hash; TWIG_HEIGHT],
    pub active_bits: [u8; BITS_BYTES],
    pub upper_path: Vec<Hash>,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum QmdbProofCodecError {
    #[error("QMDB proof is truncated at byte {offset}")]
    Truncated { offset: usize },
    #[error("QMDB proof version {0:#x} is unsupported")]
    UnsupportedVersion(u8),
    #[error("QMDB proof twig height {got} does not equal {expected}")]
    WrongTwigHeight { got: u8, expected: usize },
    #[error("QMDB proof upper path length {0} exceeds {MAX_UPPER_PATH}")]
    UpperPathTooLong(usize),
    #[error("QMDB proof value length overflows usize")]
    ValueLengthOverflow,
    #[error("QMDB proof has {0} trailing bytes")]
    TrailingBytes(usize),
}

impl QmdbProof {
    /// Encode the exact v2 proof layout consumed by gov5 and [`Self::decode`].
    pub fn encode(&self) -> Result<Vec<u8>, QmdbProofCodecError> {
        if self.upper_path.len() > MAX_UPPER_PATH {
            return Err(QmdbProofCodecError::UpperPathTooLong(self.upper_path.len()));
        }
        let value_len = u32::try_from(self.value.len())
            .map_err(|_| QmdbProofCodecError::ValueLengthOverflow)?;
        let mut out = Vec::with_capacity(
            1 + 32
                + 8
                + 1
                + TWIG_HEIGHT * 32
                + BITS_BYTES
                + 1
                + self.upper_path.len() * 32
                + 4
                + self.value.len(),
        );
        out.push(PROOF_CODEC_VERSION);
        out.extend_from_slice(&self.key);
        out.extend_from_slice(&self.slot.to_le_bytes());
        out.push(TWIG_HEIGHT as u8);
        for sibling in &self.twig_path {
            out.extend_from_slice(sibling);
        }
        out.extend_from_slice(&self.active_bits);
        out.push(self.upper_path.len() as u8);
        for sibling in &self.upper_path {
            out.extend_from_slice(sibling);
        }
        out.extend_from_slice(&value_len.to_le_bytes());
        out.extend_from_slice(&self.value);
        Ok(out)
    }

    /// Decode the exact v2 proof layout emitted by gov5 `qmdb.Proof.Marshal`.
    /// The transport envelope (SSZ/snappy/RPC) is intentionally outside this
    /// low-level verifier.
    pub fn decode(bytes: &[u8]) -> Result<Self, QmdbProofCodecError> {
        let mut pos = 0;
        let version = read_u8(bytes, &mut pos)?;
        if version != PROOF_CODEC_VERSION {
            return Err(QmdbProofCodecError::UnsupportedVersion(version));
        }
        let key = read_hash(bytes, &mut pos)?;
        let slot = u64::from_le_bytes(read_array(bytes, &mut pos)?);
        let twig_height = read_u8(bytes, &mut pos)?;
        if twig_height as usize != TWIG_HEIGHT {
            return Err(QmdbProofCodecError::WrongTwigHeight {
                got: twig_height,
                expected: TWIG_HEIGHT,
            });
        }
        let mut twig_path = [NULL_HASH; TWIG_HEIGHT];
        for hash in &mut twig_path {
            *hash = read_hash(bytes, &mut pos)?;
        }
        let active_bits = read_array(bytes, &mut pos)?;
        let upper_len = read_u8(bytes, &mut pos)? as usize;
        if upper_len > MAX_UPPER_PATH {
            return Err(QmdbProofCodecError::UpperPathTooLong(upper_len));
        }
        let mut upper_path = Vec::with_capacity(upper_len);
        for _ in 0..upper_len {
            upper_path.push(read_hash(bytes, &mut pos)?);
        }
        let value_len = u32::from_le_bytes(read_array(bytes, &mut pos)?);
        let value_len =
            usize::try_from(value_len).map_err(|_| QmdbProofCodecError::ValueLengthOverflow)?;
        let value = read_bytes(bytes, &mut pos, value_len)?.to_vec();
        if pos != bytes.len() {
            return Err(QmdbProofCodecError::TrailingBytes(bytes.len() - pos));
        }
        Ok(Self {
            key,
            value,
            slot,
            twig_path,
            active_bits,
            upper_path,
        })
    }

    /// Verify membership against a QMDB world root and the key requested by the caller.
    ///
    /// The explicit key binding is mandatory at an untrusted RPC boundary: a Merkle proof can be
    /// internally valid while answering a different query. Slot high bits must also be exhausted
    /// by the authenticated upper path, otherwise the same path could be relabelled as a twig
    /// outside the committed tree.
    pub fn verify_for_key(&self, root: &Hash, expected_key: &Hash) -> bool {
        if self.key != *expected_key {
            return false;
        }
        let mut local = (self.slot % TWIG_SIZE as u64) as usize;
        if self.active_bits[local / 8] & (1 << (local % 8)) == 0 {
            return false;
        }
        let mut node = hash_leaf(&self.key, &self.value);
        for sibling in &self.twig_path {
            node = if local & 1 == 0 {
                hash_node(&node, sibling)
            } else {
                hash_node(sibling, &node)
            };
            local >>= 1;
        }
        node = hash_node(&node, &hash_bits(&self.active_bits));
        let mut twig_id = self.slot / TWIG_SIZE as u64;
        for sibling in &self.upper_path {
            node = if twig_id & 1 == 0 {
                hash_node(&node, sibling)
            } else {
                hash_node(sibling, &node)
            };
            twig_id >>= 1;
        }
        twig_id == 0 && node == *root
    }
}

fn read_u8(bytes: &[u8], pos: &mut usize) -> Result<u8, QmdbProofCodecError> {
    Ok(*read_bytes(bytes, pos, 1)?
        .first()
        .expect("one requested byte is present"))
}

fn read_hash(bytes: &[u8], pos: &mut usize) -> Result<Hash, QmdbProofCodecError> {
    read_array(bytes, pos)
}

fn read_array<const N: usize>(
    bytes: &[u8],
    pos: &mut usize,
) -> Result<[u8; N], QmdbProofCodecError> {
    let mut out = [0; N];
    out.copy_from_slice(read_bytes(bytes, pos, N)?);
    Ok(out)
}

fn read_bytes<'a>(
    bytes: &'a [u8],
    pos: &mut usize,
    len: usize,
) -> Result<&'a [u8], QmdbProofCodecError> {
    let end = pos
        .checked_add(len)
        .filter(|end| *end <= bytes.len())
        .ok_or(QmdbProofCodecError::Truncated { offset: *pos })?;
    let out = &bytes[*pos..end];
    *pos = end;
    Ok(out)
}

/// A twig's leaf merkle tree, as [`QmdbCompatTree::evict_twig_nodes_into`]
/// hands it out.
pub type TwigNodes = Box<[Hash; 2 * TWIG_SIZE]>;

/// The internal nodes of an empty twig's leaf tree: every node at depth `d`
/// is the null subtree root of height `TWIG_HEIGHT - d`.
fn write_null_levels(nodes: &mut [Hash; 2 * TWIG_SIZE], nulls: &[Hash; TWIG_HEIGHT + 1]) {
    for (index, node) in nodes.iter_mut().enumerate().take(TWIG_SIZE).skip(1) {
        let depth = (u32::BITS - 1 - (index as u32).leading_zeros()) as usize;
        *node = nulls[TWIG_HEIGHT - depth];
    }
}

/// Writes a fresh twig's leaf tree into `nodes`: what a newly opened twig
/// holds before its first leaf.
pub(crate) fn init_twig_nodes(nodes: &mut [Hash; 2 * TWIG_SIZE]) {
    nodes.fill(NULL_HASH);
    write_null_levels(nodes, &null_level());
}

#[derive(Clone)]
struct Twig {
    /// The twig's leaves were never known here: it holds only its leaf root
    /// (a kind-3 import, [`QmdbSnapshot::dead_twigs`]); `nodes` is `None`
    /// for good, and a hydration refuses it (its entries do not hash to it).
    leaves_dropped: bool,
    /// The leaf merkle tree: `None` once the twig is evicted (full and below
    /// the retention window, `evict_twig_nodes`; or every slot dead,
    /// `trim_dead_twigs`), when only `leaf_root` is kept -- 32 B instead of
    /// 128 KiB. The entries rehash it (`twig_leaf_nodes`).
    nodes: Option<TwigNodes>,
    /// `nodes[1]`, kept when the nodes are not.
    leaf_root: Hash,
    bits: [u8; BITS_BYTES],
    bits_root: Hash,
    root: Hash,
    /// The tree's append cursor when a slot of this twig was last
    /// deactivated: a twig whose last retirement lies before the retention
    /// window's oldest cursor cannot be revived by any undo still held.
    last_retired_at: u64,
}

impl Twig {
    fn new(nulls: &[Hash; TWIG_HEIGHT + 1]) -> Self {
        Self::new_in(nulls, None)
    }

    /// An empty twig, its leaf tree written into `spare` (a tree an evicted
    /// twig gave up) when there is one: the same nodes a fresh one holds.
    fn new_in(nulls: &[Hash; TWIG_HEIGHT + 1], spare: Option<TwigNodes>) -> Self {
        let mut nodes = match spare {
            Some(mut nodes) => {
                nodes.fill(NULL_HASH);
                nodes
            }
            None => Box::new([NULL_HASH; 2 * TWIG_SIZE]),
        };
        write_null_levels(&mut nodes, nulls);
        Self::with_nodes(nodes)
    }

    /// An empty twig on a leaf tree that already holds a fresh twig's nodes
    /// ([`init_twig_nodes`]; the prefault thread's pool).
    fn with_nodes(nodes: TwigNodes) -> Self {
        let bits = [0u8; BITS_BYTES];
        let bits_root = hash_bits(&bits);
        let leaf_root = nodes[1];
        let root = hash_node(&leaf_root, &bits_root);
        Self {
            nodes: Some(nodes),
            leaf_root,
            bits,
            bits_root,
            root,
            last_retired_at: 0,
            leaves_dropped: false,
        }
    }

    /// The leaf nodes; an evicted twig is never written (appends go to the
    /// partial last twig, and a truncation hydrates the twig it cuts into
    /// first), so reaching one here is a broken invariant, not a recoverable
    /// state.
    fn nodes_mut(&mut self) -> &mut [Hash; 2 * TWIG_SIZE] {
        self.nodes.as_mut().expect("an evicted QMDB twig was written without being hydrated")
    }

    fn set_leaf(&mut self, local: usize, leaf: Hash) {
        let mut node = TWIG_SIZE + local;
        let nodes = self.nodes_mut();
        nodes[node] = leaf;
        while node > 1 {
            node >>= 1;
            nodes[node] = hash_node(&nodes[node * 2], &nodes[node * 2 + 1]);
        }
        self.leaf_root = nodes[1];
        self.refresh_root();
    }

    fn set_active(&mut self, local: usize, active: bool) {
        let byte = local / 8;
        let mask = 1 << (local % 8);
        if active {
            self.bits[byte] |= mask;
        } else {
            self.bits[byte] &= !mask;
        }
        self.bits_root = hash_bits(&self.bits);
        self.refresh_root();
    }

    fn set_leaf_unchecked(&mut self, local: usize, leaf: Hash) {
        self.nodes_mut()[TWIG_SIZE + local] = leaf;
    }

    fn recompute(&mut self) {
        let nodes = self.nodes_mut();
        // Level by level from the leaves up, each level's pairs batched across
        // the SIMD lanes (`simd::hash_parents`: one level at a time, so no
        // parent is read while written).
        let parents = twig_node_indices();
        let mut width = TWIG_SIZE / 2;
        while width >= 1 {
            crate::simd::hash_parents(&mut nodes[..], &parents[width..2 * width]);
            width /= 2;
        }
        self.leaf_root = nodes[1];
        self.bits_root = hash_bits(&self.bits);
        self.refresh_root();
    }

    /// [`Self::recompute`] after only the leaves `first..=last` changed:
    /// the nodes above that range, level by level, then the bit set and the
    /// root. Every other node must already be the hash of its children,
    /// which is what every write of a twig leaves (a fresh twig holds the
    /// null levels; an apply, an undo and a hydration recompute what they
    /// touched). Eleven levels of a node or two for a handful of appended
    /// leaves, where the full recompute is 2,047 compressions.
    fn recompute_range(&mut self, first: usize, last: usize) {
        let nodes = self.nodes_mut();
        let parents = twig_node_indices();
        let (mut first, mut last) = (TWIG_SIZE + first, TWIG_SIZE + last);
        while first > 1 {
            first /= 2;
            last /= 2;
            crate::simd::hash_parents(&mut nodes[..], &parents[first..=last]);
        }
        self.leaf_root = nodes[1];
        self.bits_root = hash_bits(&self.bits);
        self.refresh_root();
    }

    fn refresh_root(&mut self) {
        self.root = hash_node(&self.leaf_root, &self.bits_root);
    }

    /// A full, wholly dead twig known only by its leaf root.
    fn root_only(leaf_root: Hash) -> Self {
        let bits = [0u8; BITS_BYTES];
        let bits_root = hash_bits(&bits);
        Self {
            nodes: None,
            leaf_root,
            bits,
            bits_root,
            root: hash_node(&leaf_root, &bits_root),
            last_retired_at: 0,
            leaves_dropped: true,
        }
    }

    /// Whether no slot of this twig is live.
    fn is_dead(&self) -> bool {
        self.bits.iter().all(|byte| *byte == 0)
    }

    /// The bit set and root, after bits changed and leaves did not.
    fn rehash_bits(&mut self) {
        self.bits_root = hash_bits(&self.bits);
        self.refresh_root();
    }
}

/// `0..TWIG_SIZE`: the heap indices of a twig's internal nodes, sliced per
/// level for `simd::hash_parents`.
fn twig_node_indices() -> &'static [usize] {
    static INDICES: std::sync::OnceLock<Vec<usize>> = std::sync::OnceLock::new();
    INDICES.get_or_init(|| (0..TWIG_SIZE).collect())
}

/// A twig whose bit set changed; its leaves did not.
const DIRTY_BITS: u8 = 1;
/// A twig that took new leaves (and possibly bit changes).
const DIRTY_LEAVES: u8 = 2;

/// Whether the block apply's structural writes run beside each other
/// (`N42_QMDB_PARALLEL_WRITES=1`, off by default; see
/// [`QmdbCompatTree::parallel_writes`]), or what
/// [`set_parallel_writes_on_this_thread`] chose for the applying thread.
pub fn parallel_writes() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    PARALLEL_WRITES_HERE
        .try_with(std::cell::Cell::get)
        .ok()
        .flatten()
        .unwrap_or_else(|| *ON.get_or_init(|| std::env::var("N42_QMDB_PARALLEL_WRITES").is_ok_and(|v| v.trim() == "1")))
}

std::thread_local! {
    static PARALLEL_WRITES_HERE: std::cell::Cell<Option<bool>> = const { std::cell::Cell::new(None) };
}

/// Applies whose structural writes ran in parallel, since the process started.
static PARALLEL_WRITES_RUNS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// How many applies wrote in parallel ([`parallel_writes`]) so far.
pub fn parallel_writes_runs() -> u64 {
    PARALLEL_WRITES_RUNS.load(std::sync::atomic::Ordering::Relaxed)
}

/// Tests and benches: the parallel writes on or off for applies made on this
/// thread, whatever the environment says (`None` follows it again).
#[doc(hidden)]
pub fn set_parallel_writes_on_this_thread(on: Option<bool>) {
    let _ = PARALLEL_WRITES_HERE.try_with(|here| here.set(on));
}

/// Whether the block apply's serial stretch runs on the worker pool
/// (`N42_QMDB_PARALLEL_APPLY=1`, off by default; see
/// [`QmdbCompatTree::parallel_apply_writes`]), or what
/// [`set_parallel_apply_on_this_thread`] chose for the applying thread.
pub fn parallel_apply() -> bool {
    PARALLEL_APPLY_HERE
        .try_with(std::cell::Cell::get)
        .ok()
        .flatten()
        .unwrap_or_else(parallel_apply_env)
}

/// `N42_QMDB_PARALLEL_APPLY` as the environment sets it, read once.
pub fn parallel_apply_env() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| n42_env::flag("N42_QMDB_PARALLEL_APPLY", false))
}

std::thread_local! {
    static PARALLEL_APPLY_HERE: std::cell::Cell<Option<bool>> = const { std::cell::Cell::new(None) };
}

/// The largest block (in leaf operations) whose apply stays on the calling
/// thread and hashes only the paths it touched
/// (`N42_QMDB_SMALL_APPLY_OPS`, default [`SMALL_APPLY_OPS`]; 0 turns it off),
/// or what [`set_small_apply_ops`] chose for the process.
///
/// A near-empty block -- the reward accounts and the system contracts'
/// slots -- is a handful of operations, and on the block path each of them
/// was handed to the worker pool a dozen times and its twig rehashed whole
/// (2,047 compressions for five leaves): ~0.12 ms a block, the floor of a
/// catch-up run of empty blocks (`docs/P1_RUN_ROOT_DESIGN.md`). The tree,
/// the undo record and the root are the same either way
/// (`a_small_apply_equals_the_pooled_one`).
pub fn small_apply_ops() -> usize {
    match SMALL_APPLY_OPS_SET.load(std::sync::atomic::Ordering::Relaxed) {
        usize::MAX => {
            static ENV: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
            *ENV.get_or_init(|| n42_env::parse("N42_QMDB_SMALL_APPLY_OPS", SMALL_APPLY_OPS))
        }
        set => set,
    }
}

/// Whether work on `items` items goes to the worker pool: not when a block
/// of that many operations is a small apply ([`small_apply_ops`]), where a
/// hand-off to the pool costs more than the work.
pub fn pooled(items: usize) -> bool {
    items > small_apply_ops()
}

/// Default of [`small_apply_ops`].
pub const SMALL_APPLY_OPS: usize = 256;

static SMALL_APPLY_OPS_SET: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(usize::MAX);

/// Tests and benches: the small-apply bound for the process, whatever the
/// environment says (`None` follows it again).
#[doc(hidden)]
pub fn set_small_apply_ops(ops: Option<usize>) {
    SMALL_APPLY_OPS_SET.store(ops.unwrap_or(usize::MAX), std::sync::atomic::Ordering::Relaxed);
}

/// Whether a block apply refreshes the cached upper tree from the twigs it
/// marked dirty only (`N42_ROOT_UPPER_DIRTY=1`, off by default), instead of
/// comparing every twig slot with the cached leaf level; or what
/// [`set_root_upper_dirty_on_this_thread`] chose for the applying thread.
/// The root is the same either way (`upper_tree_dirty_refresh_equals_the_full_fold`).
pub fn root_upper_dirty() -> bool {
    ROOT_UPPER_DIRTY_HERE.try_with(std::cell::Cell::get).ok().flatten().unwrap_or_else(|| {
        static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        *ON.get_or_init(|| n42_env::flag("N42_ROOT_UPPER_DIRTY", false))
    })
}

std::thread_local! {
    static ROOT_UPPER_DIRTY_HERE: std::cell::Cell<Option<bool>> = const { std::cell::Cell::new(None) };
}

/// Tests and benches: the dirty-only upper refresh on or off for applies made
/// on this thread, whatever the environment says (`None` follows it again).
#[doc(hidden)]
pub fn set_root_upper_dirty_on_this_thread(on: Option<bool>) {
    let _ = ROOT_UPPER_DIRTY_HERE.try_with(|here| here.set(on));
}

/// Applies whose writes ran on the worker pool ([`parallel_apply`]) since the
/// process started.
static PARALLEL_APPLY_RUNS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// How many applies took the parallel path ([`parallel_apply`]) so far.
pub fn parallel_apply_runs() -> u64 {
    PARALLEL_APPLY_RUNS.load(std::sync::atomic::Ordering::Relaxed)
}

/// Tests and benches: the parallel apply on or off for applies made on this
/// thread, whatever the environment says (`None` follows it again).
#[doc(hidden)]
pub fn set_parallel_apply_on_this_thread(on: Option<bool>) {
    let _ = PARALLEL_APPLY_HERE.try_with(|here| here.set(on));
}

/// `N42_CEILING_SKIP_ROOT=1` (bench-only, off by default; `docs/KNOBS.md`,
/// `docs/PLAN_6M_2026_11.md` M1), or what [`set_ceiling_skip_root_on_this_thread`]
/// chose for the applying thread: a block apply (an undo-recorded apply; the
/// genesis alloc's apply is not one) keeps everything a later read needs --
/// the index lookups, the retired slots, the entries, the index inserts, the
/// twigs' active bits -- and skips the Merkle work: the leaf hashes are
/// placeholders, no twig is rehashed and the upper tree is not refreshed. The
/// root is a stand-in derived from the append cursor and the real root the
/// tree had before its first such apply ([`QmdbCompatTree::root`]); every
/// node that applies the same blocks with the knob on computes the same one.
/// Never a product path: the root commits to nothing.
pub fn ceiling_skip_root() -> bool {
    CEILING_SKIP_ROOT_HERE.try_with(std::cell::Cell::get).ok().flatten().unwrap_or_else(|| {
        static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        *ON.get_or_init(|| n42_env::flag("N42_CEILING_SKIP_ROOT", false))
    })
}

std::thread_local! {
    static CEILING_SKIP_ROOT_HERE: std::cell::Cell<Option<bool>> = const { std::cell::Cell::new(None) };
}

/// Tests: the root-less ceiling apply on or off for applies made on this
/// thread, whatever the environment says (`None` follows it again).
#[doc(hidden)]
pub fn set_ceiling_skip_root_on_this_thread(on: Option<bool>) {
    let _ = CEILING_SKIP_ROOT_HERE.try_with(|here| here.set(on));
}

/// The ceiling leg's stand-in root: the base root and the append cursor,
/// hashed. Deterministic in the blocks applied since the base.
fn ceiling_stand_in(base_root: &Hash, next_slot: u64) -> Hash {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"n42-ceiling-skip-root");
    hasher.update(base_root);
    hasher.update(&next_slot.to_le_bytes());
    *hasher.finalize().as_bytes()
}

/// The ceiling leg's placeholder leaf hashes: one per operation that writes
/// a value, none for a deletion -- the shape [`leaf_hashes`] gives, without
/// the hashing.
fn placeholder_leaves<O: LeafOps + ?Sized>(operations: &O, out: &mut Vec<Option<Hash>>) {
    out.clear();
    out.extend((0..operations.op_count()).map(|i| operations.op_value(i).map(|_| NULL_HASH)));
}

fn mark_dirty(dirty: &mut Vec<u8>, twig_id: usize, level: u8) {
    if dirty.len() <= twig_id {
        dirty.resize(twig_id + 1, 0);
    }
    dirty[twig_id] = dirty[twig_id].max(level);
}

/// The first `i` whose key equals the one before it (sorted operations name
/// each key once), on the pool for a block-sized set: the lowest such `i`,
/// as the one pass finds it.
fn first_duplicate<O: LeafOps + ?Sized>(operations: &O) -> Option<usize> {
    let count = operations.op_count();
    #[cfg(feature = "rayon")]
    if count >= 16_384 {
        use rayon::prelude::*;
        return (1..count).into_par_iter().with_min_len(4096).find_first(|&i| operations.op_key(i - 1) == operations.op_key(i));
    }
    (1..count).find(|&i| operations.op_key(i - 1) == operations.op_key(i))
}

/// The leaf hash of every operation that writes a value, on the worker pool
/// when the `rayon` feature is on, into `out` (emptied first, then written
/// in place a chunk to a task).
fn leaf_hashes<O: LeafOps + ?Sized>(operations: &O, out: &mut Vec<Option<Hash>>) {
    out.clear();
    let count = operations.op_count();
    out.resize(count, None);
    // A chunk at a time, its leaves batched across the SIMD lanes.
    let chunk = |(chunk, out): (usize, &mut [Option<Hash>])| {
        let first = chunk * LEAF_CHUNK;
        let jobs: Vec<(&Hash, &[u8])> = (first..first + out.len())
            .filter_map(|i| operations.op_value(i).map(|value| (operations.op_key(i), value)))
            .collect();
        let mut hashes = vec![NULL_HASH; jobs.len()];
        crate::simd::hash_leaves(&jobs, &mut hashes);
        let mut hashes = hashes.into_iter();
        for (i, slot) in out.iter_mut().enumerate() {
            *slot = operations.op_value(first + i).and_then(|_| hashes.next());
        }
    };
    #[cfg(feature = "rayon")]
    if pooled(count) {
        use rayon::prelude::*;
        out.par_chunks_mut(LEAF_CHUNK).enumerate().for_each(chunk);
    } else {
        out.chunks_mut(LEAF_CHUNK).enumerate().for_each(chunk);
    }
    #[cfg(not(feature = "rayon"))]
    out.chunks_mut(LEAF_CHUNK).enumerate().for_each(chunk);
}

/// A block's leaf hashes, computed ahead of its apply
/// ([`QmdbCompatTree::apply_ops_recorded_phased_with`]): the same hashes the
/// apply computes for itself, one per operation (`None` for a deletion), on
/// the worker pool, without the tree -- so a caller holding the tree behind a
/// lock or a lease can hash before it takes the tree.
#[derive(Debug, Clone, Default)]
pub struct LeafHashes {
    hashes: Vec<Option<Hash>>,
    identity: Option<std::sync::Arc<()>>,
}

impl LeafHashes {
    /// The leaf hashes of `operations`, which must be sorted (the apply's
    /// order); unsorted operations give an empty set, which the apply
    /// ignores.
    pub fn of(operations: &QmdbOps) -> Self {
        let mut hashes = Vec::new();
        if operations.is_sorted() {
            if ceiling_skip_root() {
                placeholder_leaves(operations, &mut hashes);
            } else {
                leaf_hashes(operations, &mut hashes);
            }
        }
        Self { hashes, identity: Some(std::sync::Arc::clone(operations.identity())) }
    }

    /// How many operations the hashes cover.
    pub fn len(&self) -> usize {
        self.hashes.len()
    }

    /// Whether there are none.
    pub fn is_empty(&self) -> bool {
        self.hashes.is_empty()
    }

    /// Whether these hashes belong to this exact immutable version of the
    /// operations. The retained identity cannot be reused after a change
    /// or after the original operations are dropped.
    fn belongs_to(&self, operations: &QmdbOps) -> bool {
        self.hashes.len() == operations.len()
            && self.identity.as_ref().is_some_and(|id| std::sync::Arc::ptr_eq(id, operations.identity()))
    }
}

/// Operations per unit of parallel work on the block path: small enough to
/// spread a block over the pool, large enough that a unit is not dominated by
/// its scheduling (half the CPU of a 50M-key profile was rayon's, with a task
/// per operation or per twig; `docs/QMDB_LAYERZERO_COMPARISON.md` section 6.5).
const LEAF_CHUNK: usize = 1024;

/// The slot each operation's key currently occupies, if any, into `out`
/// (emptied first; written in place by the worker pool).
fn held_slots<O: LeafOps + ?Sized>(
    index: &KeyIndex,
    entries: &Entries,
    operations: &O,
    out: &mut Vec<Option<u64>>,
    places: Option<&mut Vec<u32>>,
) {
    out.clear();
    let count = operations.op_count();
    out.resize(count, None);
    // With `places`, where each found key's bucket is, for the inserts
    // (`TagIndex::insert_sorted_known_at`).
    if let Some(places) = places {
        places.clear();
        places.resize(count, crate::index::NOT_FOUND_AT);
        index.get_batch_ahead_at(
            out,
            Some(places.as_mut_slice()),
            |i| operations.op_key(i),
            |slot| entries.key(slot as usize),
            |slot, stage| entries.prefetch_key(slot as usize, stage),
        );
        return;
    }
    // On the worker pool, buckets prefetched a few keys ahead
    // (`TagIndex::get_batch`): the same answers as one `get` a key, with the
    // probes' cache misses overlapped instead of taken one by one.
    // The confirmations' entry reads (an offset, then a record, in a file
    // store) are prefetched ahead of them (`TagIndex::get_batch_ahead`).
    index.get_batch_ahead(
        out,
        |i| operations.op_key(i),
        |slot| entries.key(slot as usize),
        |slot, stage| entries.prefetch_key(slot as usize, stage),
    );
}

/// What each appended pair's key held before the block, for
/// `TagIndex::insert_sorted_known`: `held` itself when every operation
/// appends (a transfer block), else `held` of the appending operations.
fn held_of_appended<'h>(held: &'h [Option<u64>], appended: usize, appends: impl Fn(usize) -> bool) -> std::borrow::Cow<'h, [Option<u64>]> {
    if appended == held.len() {
        return std::borrow::Cow::Borrowed(held);
    }
    std::borrow::Cow::Owned(held.iter().enumerate().filter(|(i, _)| appends(*i)).map(|(_, held)| *held).collect())
}

/// Clears every slot `held` names in its twig's bit set and marks the twig
/// for a bit-set rehash. Serial and proportional to the block: a cleared bit
/// is one write, where the bitmap over every slot and the parallel pass over
/// every twig this replaced grew with the state.
fn retire_twigs(slots: usize, twigs: &mut [Twig], dirty: &mut Vec<u8>, held: &[Option<u64>]) {
    let cursor = slots as u64;
    if dirty.len() < twigs.len() {
        dirty.resize(twigs.len(), 0);
    }
    for slot in held.iter().flatten() {
        let slot = *slot as usize;
        let (twig_id, local) = (slot / TWIG_SIZE, slot % TWIG_SIZE);
        let twig = &mut twigs[twig_id];
        twig.bits[local / 8] &= !(1 << (local % 8));
        twig.last_retired_at = cursor;
        dirty[twig_id] = dirty[twig_id].max(DIRTY_BITS);
    }
}

/// The slots `held` names, ascending and without repeats, into `out`
/// (emptied first): the order the forest's delta lists them in.
#[cfg(feature = "rayon")]
fn sorted_retired_into(held: &[Option<u64>], out: &mut Vec<u64>) {
    use rayon::prelude::*;
    out.clear();
    // Collected in chunks: an unindexed `flatten` hands rayon one-item
    // pieces, which cost more than the sort.
    let pieces: Vec<Vec<u64>> = held.par_chunks(4096).map(|chunk| chunk.iter().flatten().copied().collect()).collect();
    out.reserve(pieces.iter().map(Vec::len).sum());
    for piece in &pieces {
        out.extend_from_slice(piece);
    }
    out.par_sort_unstable();
    out.dedup();
}

/// Twigs one task of [`retire_sorted_parallel`] owns.
#[cfg(feature = "rayon")]
const RETIRE_GROUP: usize = 16;

/// [`retire_twigs`] and the entry store's retirement (`active`, its live
/// bits, 64 slots a word) over `sorted` (ascending, distinct) on the pool: the
/// twigs cut into groups of [`RETIRE_GROUP`], each group's twigs, dirty marks
/// and active words -- disjoint, since a twig is 32 whole words -- handed to
/// one task with the group's slots. Every bit cleared and every mark and
/// cursor set is what the serial walks set, in whatever order.
#[cfg(feature = "rayon")]
fn retire_sorted_parallel(active: &mut [u64], twigs: &mut [Twig], dirty: &mut Vec<u8>, cursor: u64, sorted: &[u64]) {
    use rayon::prelude::*;
    const WORDS: usize = TWIG_SIZE / 64;
    if dirty.len() < twigs.len() {
        dirty.resize(twigs.len(), 0);
    }
    type Task<'a> = (usize, &'a mut [Twig], &'a mut [u64], &'a mut [u8], &'a [u64]);
    let mut tasks: Vec<Task<'_>> = Vec::new();
    let (mut twigs_rest, mut active_rest, mut dirty_rest, mut slots_rest) = (twigs, active, dirty.as_mut_slice(), sorted);
    // The first twig and word the rests start at.
    let mut at_twig = 0usize;
    while let Some(first) = slots_rest.first() {
        let group = (*first as usize / TWIG_SIZE) / RETIRE_GROUP * RETIRE_GROUP;
        let skip = group - at_twig;
        let (twigs_left, dirty_left, active_left) = (twigs_rest.len(), dirty_rest.len(), active_rest.len());
        let (_, group_twigs) = std::mem::take(&mut twigs_rest).split_at_mut(skip.min(twigs_left));
        let (group_twigs, rest) = group_twigs.split_at_mut(RETIRE_GROUP.min(twigs_left.saturating_sub(skip)));
        twigs_rest = rest;
        let (_, group_dirty) = std::mem::take(&mut dirty_rest).split_at_mut(skip.min(dirty_left));
        let (group_dirty, rest) = group_dirty.split_at_mut(RETIRE_GROUP.min(dirty_left.saturating_sub(skip)));
        dirty_rest = rest;
        let (_, group_active) = std::mem::take(&mut active_rest).split_at_mut((skip * WORDS).min(active_left));
        let (group_active, rest) = group_active.split_at_mut((RETIRE_GROUP * WORDS).min(active_left.saturating_sub(skip * WORDS)));
        active_rest = rest;
        let end = ((group + RETIRE_GROUP) * TWIG_SIZE) as u64;
        let (slots, rest) = slots_rest.split_at(slots_rest.partition_point(|slot| *slot < end));
        slots_rest = rest;
        at_twig = group + RETIRE_GROUP;
        tasks.push((group, group_twigs, group_active, group_dirty, slots));
    }
    tasks.into_par_iter().for_each(|(group, twigs, active, dirty, slots)| {
        for slot in slots {
            let slot = *slot as usize;
            let (twig_id, local) = (slot / TWIG_SIZE - group, slot % TWIG_SIZE);
            let twig = &mut twigs[twig_id];
            twig.bits[local / 8] &= !(1 << (local % 8));
            twig.last_retired_at = cursor;
            dirty[twig_id] = dirty[twig_id].max(DIRTY_BITS);
            active[slot / 64 - group * WORDS] &= !(1 << (slot % 64));
        }
    });
}

/// The undo entries for the slots `held` names: what each holds now. The
/// index names live slots only, which always have their payload.
fn undo_entries(entries: &Entries, held: &[Option<u64>]) -> Vec<UndoEntry> {
    let entry = |slot: &u64| UndoEntry {
        slot: *slot,
        key: entries.key(*slot as usize),
        value: entries.value(*slot as usize).to_vec(),
    };
    #[cfg(feature = "rayon")]
    if !pooled(held.len()) {
        return held.iter().flatten().map(entry).collect();
    }
    #[cfg(feature = "rayon")]
    {
        use rayon::prelude::*;
        // In chunks: an unindexed `flatten().collect()` assembles the result
        // through a linked list of pieces, and per-item work this small is
        // dominated by scheduling on a wide pool.
        let pieces: Vec<Vec<UndoEntry>> =
            held.par_chunks(2048).map(|chunk| chunk.iter().flatten().map(entry).collect()).collect();
        let mut out = Vec::with_capacity(pieces.iter().map(Vec::len).sum());
        for piece in pieces {
            out.extend(piece);
        }
        out
    }
    #[cfg(not(feature = "rayon"))]
    {
        held.iter().flatten().map(entry).collect()
    }
}

/// Where [`QmdbCompatTree::apply_sorted_ops_phased`] spent its time, in
/// microseconds.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ApplyPhases {
    /// Operations applied.
    pub ops: usize,
    /// Collecting, the sortedness check or sort, and the duplicate check.
    pub sort_us: u64,
    /// Leaf hashes and the current-slot lookups, on the worker pool.
    pub leaves_us: u64,
    /// The leaf hashes alone (part of `leaves_us`).
    pub leaf_hashes_us: u64,
    /// The undo record's entries, on the worker pool.
    pub undo_us: u64,
    /// `undo_us` plus the retirement of the slots the block replaces, on the
    /// worker pool.
    pub retire_us: u64,
    /// The serial structural writes: appending entries and leaves.
    pub writes_us: u64,
    /// The appends' index inserts, per shard on the worker pool.
    pub index_us: u64,
    /// Rehashing the touched twigs, in parallel.
    pub rehash_us: u64,
    /// The upper tree's refresh and the root read after the rehash.
    pub root_us: u64,
    /// Twigs in the tree when the root was read.
    pub twigs: usize,
    /// Twigs the block marked for a rehash (leaves or bits).
    pub dirty_twigs: usize,
    /// Page faults the applying thread took before the writes: the sort,
    /// the leaf hashes and lookups, the undo, the reserves, the retirement
    /// (the worker pool's own faults are not counted).
    pub prep_faults: u64,
    /// Page faults the applying thread took in the structural writes: the
    /// entry appends, the new twigs, the leaves.
    pub writes_faults: u64,
    /// Page faults the applying thread took in the index inserts, the
    /// rehash and the root read.
    pub hash_faults: u64,
    /// `writes_faults` by structure: the record bytes copied into the entry
    /// file's tail buffer.
    pub entries_faults: u64,
    /// See `entries_faults`: the entry offsets' segments.
    pub offsets_faults: u64,
    /// See `entries_faults`: the entries' active bits.
    pub bits_faults: u64,
    /// See `entries_faults`: the twigs (new trees, leaves, bits, the dirty
    /// marks).
    pub twigs_faults: u64,
    /// See `entries_faults`: the undo record's appended keys.
    pub undo_faults: u64,
    /// See `entries_faults`: the block's temporaries (the appends' key and
    /// slot pairs).
    pub tmp_faults: u64,
    /// The key index: its removals in the writes, plus the inserts (also
    /// counted in `hash_faults`).
    pub index_faults: u64,
    /// `writes_us` by structure, microseconds: the appends' key and slot
    /// pairs.
    pub writes_pairs_us: u64,
    /// See `writes_pairs_us`: the undo record's appended keys (the serial
    /// writes only; 0 when the writes ran beside each other).
    pub writes_undo_us: u64,
    /// See `writes_pairs_us`: the twigs' leaves and active bits (the serial
    /// writes only).
    pub writes_twigs_us: u64,
    /// See `writes_pairs_us`: the entry store's appends (records, offsets,
    /// active bits); the three writes together when they ran beside each
    /// other.
    pub writes_entries_us: u64,
    /// See `writes_pairs_us`: the index removals of deleted keys.
    pub writes_remove_us: u64,
    /// `N42_QMDB_APPLY_FAST`: the apply took the fast path.
    pub apply_fast: bool,
    /// The fast path's operation-only prep was built before the lease.
    pub prep_ahead: bool,
    /// Microseconds the prep took to build (before the lease when
    /// `prep_ahead`, else inside `sort_us`).
    pub prep_us: u64,
    /// The fast path's bucketed retirement (sort, bits, the delta's sorted
    /// list), inside `retire_us`.
    pub fast_bucket_us: u64,
}

/// Rehashes every twig marked in `dirty`, each independently of the others.
///
/// Only the marked twigs reach the pool, split by their work: a recompute is
/// ~2,000 compressions and goes a twig to a task; a bit-set rehash is one and
/// goes in batches.
fn rehash_dirty(twigs: &mut [Twig], dirty: &[u8]) {
    let mut leaves: Vec<&mut Twig> = Vec::new();
    let mut bits: Vec<&mut Twig> = Vec::new();
    for (twig, mark) in twigs.iter_mut().zip(dirty) {
        match *mark {
            DIRTY_LEAVES => leaves.push(twig),
            DIRTY_BITS => bits.push(twig),
            _ => {}
        }
    }
    #[cfg(feature = "rayon")]
    {
        use rayon::prelude::*;
        rayon::join(
            || leaves.par_iter_mut().for_each(|twig| twig.recompute()),
            || bits.par_iter_mut().with_min_len(512).for_each(|twig| twig.rehash_bits()),
        );
    }
    #[cfg(not(feature = "rayon"))]
    {
        leaves.iter_mut().for_each(|twig| twig.recompute());
        bits.iter_mut().for_each(|twig| twig.rehash_bits());
    }
}

/// A twig's leaf tree hashed from its entries: the first `filled` slots'
/// leaves (the rest null), every level above them. What an evicted twig held.
/// A slot that keeps only its leaf hash (a compacted twig's dead slot)
/// contributes the stored hash; every other slot is hashed from its payload.
fn twig_leaf_nodes(entries: &Entries, twig_id: usize, filled: usize) -> Box<[Hash; 2 * TWIG_SIZE]> {
    let mut nodes = Box::new([NULL_HASH; 2 * TWIG_SIZE]);
    let base = twig_id * TWIG_SIZE;
    let mut stored: Vec<(usize, Hash)> = Vec::new();
    let mut jobs: Vec<(&Hash, &[u8])> = Vec::with_capacity(filled);
    for slot in base..base + filled {
        match entries.read(slot) {
            SlotRef::Payload(key, value) => jobs.push((key, value)),
            SlotRef::HashOnly(hash) => {
                stored.push((slot - base, *hash));
                // Hashed with the rest, then overwritten: the batch stays whole.
                jobs.push((&NULL_HASH, &[]));
            }
        }
    }
    crate::simd::hash_leaves(&jobs, &mut nodes[TWIG_SIZE..TWIG_SIZE + filled]);
    for (local, hash) in stored {
        nodes[TWIG_SIZE + local] = hash;
    }
    hash_twig_parents(&mut nodes);
    nodes
}

/// Fills every level of a twig's leaf tree above its leaves.
fn hash_twig_parents(nodes: &mut [Hash; 2 * TWIG_SIZE]) {
    let parents = twig_node_indices();
    let mut width = TWIG_SIZE / 2;
    while width >= 1 {
        crate::simd::hash_parents(&mut nodes[..], &parents[width..2 * width]);
        width /= 2;
    }
}

/// Bytes of a twig's active-bit set (one bit per slot, slot `i` at
/// `bits[i / 8] >> (i % 8)`), the `active_bits` of a [`QmdbProof`].
pub const TWIG_BITS_BYTES: usize = BITS_BYTES;

/// The hash a twig commits its active-bit set under: `blake3(0x03 || bits)`,
/// exactly what the live tree and [`QmdbProof::verify_for_key`] use. Public
/// for a historical prover that rebuilds a twig root at a past height.
pub fn twig_bits_hash(bits: &[u8; BITS_BYTES]) -> Hash {
    hash_bits(bits)
}

/// A twig's committed root, `hash_node(leaf_root, bits_hash)`.
pub fn twig_root_of(leaf_root: &Hash, bits: &[u8; BITS_BYTES]) -> Hash {
    hash_node(leaf_root, &hash_bits(bits))
}

/// A twig's leaf merkle tree over its first `leaves.len()` leaf hashes (at
/// most [`TWIG_SIZE`]; the rest null), every level above them: what the live
/// tree holds for a twig with that many slots appended (`twig_leaf_nodes`).
/// `nodes[1]` is the leaf root and `nodes[TWIG_SIZE + i]` leaf `i`, so a
/// membership path is read from it the way [`QmdbCompatTree::prove`] reads it.
pub fn twig_leaf_tree(leaves: &[Hash]) -> TwigNodes {
    assert!(leaves.len() <= TWIG_SIZE, "a twig holds at most {TWIG_SIZE} leaves");
    let mut nodes = Box::new([NULL_HASH; 2 * TWIG_SIZE]);
    nodes[TWIG_SIZE..TWIG_SIZE + leaves.len()].copy_from_slice(leaves);
    hash_twig_parents(&mut nodes);
    nodes
}

/// The leaf root of a full twig whose leaves are `leaves`.
fn twig_leaf_root(leaves: &[Hash]) -> Hash {
    let mut nodes = Box::new([NULL_HASH; 2 * TWIG_SIZE]);
    nodes[TWIG_SIZE..TWIG_SIZE + leaves.len()].copy_from_slice(leaves);
    hash_twig_parents(&mut nodes);
    nodes[1]
}

/// [`rehash_dirty`] for a small apply ([`small_apply_ops`]) that appended
/// slots `first_slot..next_slot`, on the calling thread: a twig that took
/// new leaves rehashes only the paths above them
/// ([`Twig::recompute_range`]; the appended slots are the only leaves an
/// apply writes), a twig that only retired slots its bit set. The same
/// twigs as [`rehash_dirty`] leaves.
fn rehash_dirty_small(twigs: &mut [Twig], dirty: &[u8], first_slot: u64, next_slot: u64) {
    for (twig_id, mark) in dirty.iter().enumerate().filter(|(_, mark)| **mark != 0) {
        let Some(twig) = twigs.get_mut(twig_id) else { continue };
        if *mark != DIRTY_LEAVES {
            twig.rehash_bits();
            continue;
        }
        let start = (twig_id * TWIG_SIZE) as u64;
        let (from, to) = (first_slot.max(start), next_slot.min(start + TWIG_SIZE as u64));
        if from < to {
            twig.recompute_range((from - start) as usize, (to - 1 - start) as usize);
            #[cfg(debug_assertions)]
            {
                let mut whole = twig.clone();
                whole.recompute();
                debug_assert!(whole.root == twig.root, "the ranged twig rehash diverged from the full recompute");
            }
        } else {
            twig.recompute();
        }
    }
}

/// Recomputes every twig, a twig to a task on the worker pool.
fn recompute_all(twigs: &mut [Twig]) {
    #[cfg(feature = "rayon")]
    {
        use rayon::prelude::*;
        twigs.par_iter_mut().filter(|twig| twig.nodes.is_some()).for_each(Twig::recompute);
    }
    #[cfg(not(feature = "rayon"))]
    {
        twigs.iter_mut().filter(|twig| twig.nodes.is_some()).for_each(Twig::recompute);
    }
}

fn hash_bits(bits: &[u8; BITS_BYTES]) -> Hash {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&[BITS_PREFIX]);
    hasher.update(bits);
    *hasher.finalize().as_bytes()
}

/// One slot deactivated during a block: it was live with `(key, value)`
/// immediately before the block. A slot dies at most once — slots are never
/// reused — so entries never conflict across blocks.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct UndoEntry {
    /// The slot that was deactivated.
    pub slot: u64,
    /// The key it held.
    pub key: Hash,
    /// The value it held.
    pub value: Vec<u8>,
}

/// One block's undo record: what it takes to roll the tree back across it.
///
/// This is gov5's `BlockUndo`. The append-only structure makes the revert
/// exact: slots the block appended occupy `[prev_next_slot, next_slot)` and are
/// truncated; slots it deactivated are `entries` and are revived. A QMDB root
/// is a function of the append history, so re-executing a competing block on
/// an un-reverted tree appends at shifted slots and forks the root permanently
/// against a node that only ever applied the winner. Reverting first restores
/// the exact pre-block tree, and re-applying the sibling then lands on the same
/// slots on every node.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct BlockUndo {
    /// The append cursor before the block's operations.
    pub prev_next_slot: u64,
    /// The slots the block deactivated, with what they held -- or, when
    /// `slots_only`, just the slots: a tree whose entries live in the file
    /// reads a retired slot's key at revival, the only time it is needed,
    /// instead of 133,000 random reads on every block (loop123).
    pub entries: Vec<UndoEntry>,
    /// The record names retired slots only, in `slots` (`entries` stays
    /// empty): a file-backed tree reads a retired slot's key at revival.
    #[serde(default)]
    pub slots_only: bool,
    /// With `slots_only`, the slots the block deactivated. Eight bytes a
    /// slot where an `UndoEntry` with an empty key and value took 64: a full
    /// block retires ~147,000 slots and the forest keeps a record per block
    /// in its window.
    #[serde(default)]
    pub slots: Vec<u64>,
    /// `appended_keys[i]` is the key appended at slot `prev_next_slot + i`.
    /// Not needed to revert an in-memory tree, whose entries are always
    /// readable; carried so the record is self-describing, as gov5's is.
    pub appended_keys: Vec<Hash>,
}

impl BlockUndo {
    /// Every slot the block deactivated, whichever form the record takes.
    pub fn retired_slots(&self) -> impl Iterator<Item = u64> + '_ {
        self.entries.iter().map(|entry| entry.slot).chain(self.slots.iter().copied())
    }

    /// How many slots the block deactivated.
    pub fn retired_len(&self) -> usize {
        self.entries.len() + self.slots.len()
    }
}

/// Why an undo record could not be applied.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum QmdbUndoError {
    /// The record was taken from a tree further along than this one.
    #[error("undo record is ahead of this tree (prev={prev}, next={next})")]
    Ahead {
        /// The record's cursor.
        prev: u64,
        /// The tree's cursor.
        next: u64,
    },
    /// A block is being recorded; reverting under it would corrupt the record.
    #[error("cannot apply an undo record while undo recording is active")]
    RecordingActive,
    /// The entry file could not be shortened.
    #[error("QMDB entry store: {0}")]
    Store(String),
    /// An evicted boundary twig could not be brought back before the undo
    /// began: nothing was changed, the tree is as it was.
    #[error("QMDB undo could not hydrate a twig before reverting: {0}")]
    Hydrate(String),
    /// A revived slot's entry disagrees with the record — the record does not
    /// belong to this tree's history.
    #[error("undo entry for slot {slot} does not match the tree's entry")]
    EntryMismatch {
        /// The slot in question.
        slot: u64,
    },
    /// The undo would truncate into a compacted twig: `entries.relocated` is
    /// never cut. Compaction takes only twigs below the undo horizon, so a
    /// record inside the retention window never gets here. Nothing changed.
    #[error("undo to slot {prev} would cut into relocated twig {twig}")]
    RelocatedTwig {
        /// The record's cursor.
        prev: u64,
        /// The highest relocated twig.
        twig: usize,
    },
    /// The undo would revive a slot that keeps only its leaf hash (a
    /// compacted twig's dead slot, retired before the undo horizon). Nothing
    /// changed.
    #[error("undo would revive slot {slot}, which keeps only its leaf hash")]
    HashOnlySlot {
        /// The slot in question.
        slot: u64,
    },
}


/// Relocated twigs an offsets segment (512 twigs) needs before its other
/// twigs are compacted whatever their dead share (stage 4 of
/// `docs/QMDB_COMPACTION_DESIGN.md`): three quarters.
pub const SEGMENT_MOP_UP_TWIGS: usize = 384;

/// What [`QmdbCompatTree::compact_twigs`] did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CompactReport {
    /// Twigs rewritten into `entries.relocated`.
    pub twigs: usize,
    /// Bytes appended to `entries.relocated`.
    pub bytes_written: u64,
    /// Bytes the compacted twigs held where they were before (their records
    /// in `entries.log`, or their previous group): what punching frees.
    pub bytes_reclaimable: u64,
    /// Each compacted twig's live key with its read-view location before
    /// and after (`crate::entry_view`), for a read view to retarget the
    /// keys it holds before the old bytes are punched.
    pub moves: Vec<(Hash, u64, u64)>,
    /// The ranges the compacted twigs' records left, one a twig: free to
    /// punch once no reader can still name them
    /// (`docs/QMDB_COMPACTION_DESIGN.md` 3.5).
    pub freed: Vec<(usize, crate::entry_store::FileRange)>,
    /// Where an incremental scan resumes ([`QmdbCompatTree::compact_twigs_from`]).
    pub next_twig: usize,
}

/// Why [`QmdbCompatTree::compact_twigs`] stopped. Twigs compacted before the
/// error stay compacted; the one it stopped at is unchanged.
#[derive(Debug, Clone, thiserror::Error, PartialEq, Eq)]
pub enum QmdbCompactError {
    /// The relocated file could not be written or synced, or a twig could
    /// not be laid out.
    #[error("QMDB compaction: {0}")]
    Store(String),
    /// A group's leaves do not hash to the twig's leaf root: the entry store
    /// disagrees with the tree. Nothing was written for the twig.
    #[error("QMDB compaction: twig {twig}'s group does not hash to its leaf root")]
    LeafRootMismatch {
        /// The twig.
        twig: usize,
    },
}

/// The key -> slot index: fingerprints confirmed against the entry store
/// (`crate::index`).
type KeyIndex = crate::index::TagIndex;

/// Hashes a [`Hash`] key by its bytes 8..16, mixed with a per-process seed:
/// a `HashMap<Hash, _>` hasher for 32-byte keys. The tree's index no longer
/// uses it (`crate::index`); it stays for callers keying maps by QMDB keys.
///
/// A map sharded by `key[0]` needs a hash that does not depend on `key[0]`:
/// the previous hasher took `key[0..8]` -- and, fed through `Hash for [u8; 32]`,
/// the slice's length prefix as well -- so every key in a shard shared the
/// hash's low byte, and the table started probing at one bucket in 256
/// (lookups 92 -> 22 ns on the real 1.74M-key state, 140 -> 37 ns at 50M
/// keys, `docs/QMDB_LAYERZERO_COMPARISON.md` section 6.3). Keys are hashes an
/// attacker can grind, hence the seed. Only ever fed 32-byte keys; shorter
/// writes (the length prefix) are ignored.
pub struct KeyPrefixHasher(u64);

/// A random seed per process, taken from std's randomly keyed hasher.
fn key_hash_seed() -> u64 {
    static SEED: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *SEED.get_or_init(|| {
        use std::hash::{BuildHasher, Hasher};
        let mut hasher = std::collections::hash_map::RandomState::new().build_hasher();
        hasher.write_u64(0x6e34_325f_7177_6d62);
        hasher.finish() | 1
    })
}

impl Default for KeyPrefixHasher {
    #[inline]
    fn default() -> Self {
        Self(key_hash_seed())
    }
}

impl std::hash::Hasher for KeyPrefixHasher {
    #[inline]
    fn finish(&self) -> u64 {
        let x = self.0.wrapping_mul(0x9E37_79B9_7F4A_7C15);
        x ^ (x >> 29)
    }
    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        if bytes.len() >= 16 {
            self.0 ^= u64::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]]);
        }
    }
    #[inline]
    fn write_usize(&mut self, _length_prefix: usize) {}
}

/// The upper tree over the twig roots, kept between [`QmdbCompatTree::root`]
/// calls: `nodes[cap + i]` is twig `i`'s root (`NULL_HASH` past the last twig),
/// `nodes[i] = hash_node(nodes[2i], nodes[2i + 1])`, `cap` the twig count's next
/// power of two -- exactly the fold `root` used to rebuild from zero on every
/// call. A root read compares the leaf level with the twigs (a sequential scan
/// of 32-byte roots) and rehashes only the ancestors of the roots that changed,
/// so no mutation path has to report what it touched.
///
/// `synced` says the leaf level equals the twigs' roots as of the last refresh
/// and no mutation has run since: only then may a block apply refresh it from
/// the twigs it marked ([`root_upper_dirty`]). Every mutation path outside the
/// block apply clears it ([`QmdbCompatTree::upper_stale`]); the apply clears it
/// on entry and sets it again only with the root it returns.
#[derive(Clone, Default)]
struct UpperTree {
    cap: usize,
    nodes: Vec<Hash>,
    synced: bool,
}

impl UpperTree {
    /// Rebuilds every level for `count` twigs at capacity `cap`.
    fn rebuild(&mut self, cap: usize, count: usize, root_of: impl Fn(usize) -> Hash) {
        self.cap = cap;
        self.nodes = vec![NULL_HASH; cap * 2];
        for index in 0..count {
            self.nodes[cap + index] = root_of(index);
        }
        for index in (1..cap).rev() {
            self.nodes[index] = hash_node(&self.nodes[index * 2], &self.nodes[index * 2 + 1]);
        }
    }

    /// Writes the roots of the twigs `ids` names (ascending, below `cap`) into
    /// the leaf level and rehashes the ancestors of those that changed. With
    /// `0..cap` this is the full scan [`QmdbCompatTree::root`] does.
    fn refresh(&mut self, ids: impl Iterator<Item = usize>, root_of: impl Fn(usize) -> Hash) {
        let cap = self.cap;
        let mut changed: Vec<usize> = Vec::new();
        for index in ids {
            let root = root_of(index);
            if self.nodes[cap + index] != root {
                self.nodes[cap + index] = root;
                changed.push(cap + index);
            }
        }
        // `changed` ascends, so each level's parents ascend and dedup in place.
        while changed.first().is_some_and(|node| *node > 1) {
            let mut parents: Vec<usize> = changed.iter().map(|node| node / 2).collect();
            parents.dedup();
            let nodes = &self.nodes;
            let hash_parent = |parent: &usize| hash_node(&nodes[parent * 2], &nodes[parent * 2 + 1]);
            #[cfg(feature = "rayon")]
            let hashes: Vec<Hash> = if parents.len() >= 1024 {
                use rayon::prelude::*;
                parents.par_iter().with_min_len(256).map(hash_parent).collect()
            } else {
                parents.iter().map(hash_parent).collect()
            };
            #[cfg(not(feature = "rayon"))]
            let hashes: Vec<Hash> = parents.iter().map(hash_parent).collect();
            for (parent, hash) in parents.iter().zip(hashes) {
                self.nodes[*parent] = hash;
            }
            changed = parents;
        }
    }
}

/// Told before a tree cuts its entry file, so a reader that addresses the file
/// by byte offset outside the tree's lock (`crate::entry_view::EntryFileView`)
/// can stop reading the bytes that are about to go: reading a mapped page past
/// the file's end is a `SIGBUS`, not an error.
pub trait TruncationGuard: Send + Sync {
    /// The file is about to be cut to `new_len` bytes. Returns once no reader
    /// can still reach a record at or past `new_len`.
    fn before_truncate(&self, new_len: u64);
}

/// A correctness-first QMDB tree for cross-client bootstrap and vectors.
///
/// The upper tree is cached and refreshed along changed paths ([`UpperTree`]).
pub struct QmdbCompatTree {
    entries: Entries,
    index: KeyIndex,
    twigs: Vec<Twig>,
    next_slot: u64,
    /// The record being captured, between `start_undo_recording` and
    /// `stop_undo_recording`.
    recording: Option<BlockUndo>,
    /// The upper tree as of the last root read.
    upper: std::sync::Mutex<UpperTree>,
    /// Every twig below this id holds no leaf nodes: where the next
    /// `evict_twig_nodes` starts.
    evicted_below: usize,
    /// Told before `apply_undo` cuts the entry file.
    truncation_guard: Option<std::sync::Arc<dyn TruncationGuard>>,
    /// Leaf trees evicted twigs gave up, reused by the next twigs the tree
    /// opens ([`TWIG_POOL_CAP`] at most): the tree evicts full twigs about
    /// as fast as it opens new ones, so a 128 KiB tree is recycled instead of
    /// freed on the eviction and allocated again on the append.
    spare_twig_nodes: Vec<TwigNodes>,
    /// The last block apply's retired slots, ascending, with the append
    /// cursor the block started from ([`Self::retired_sorted`]): the parallel
    /// retirement sorts them to split the work by twig, and the forest's
    /// delta, which lists the same slots sorted, takes them instead of
    /// sorting again. Empty when the apply retired serially.
    retired_sorted: (u64, Vec<u64>),
    /// `N42_CEILING_SKIP_ROOT`: the append cursor and the real root of the
    /// tree as the first block apply under the knob found it; every root
    /// after it is a stand-in derived from these ([`ceiling_skip_root`]).
    ceiling_base: Option<(u64, Hash)>,
    /// `N42_QMDB_APPLY_FAST`: the last block apply's parts of its delta,
    /// for the forest to take ([`Self::take_fast_delta_parts`]); cleared by
    /// every apply.
    fast_parts: Option<apply_fast::FastParts>,
}

/// The most evicted leaf trees a tree keeps for reuse: 128 MiB. A head move
/// after a persistence batch evicts up to a few thousand at once; the rest
/// go back to the caller ([`QmdbCompatTree::evict_twig_nodes_into`]).
pub const TWIG_POOL_CAP: usize = 1024;

/// Twigs opened with no leaf tree in the pool ([`TWIG_POOL_CAP`]): each is a
/// fresh 128 KiB allocation under the tree's owner's lock.
static TWIG_POOL_MISSES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

pub use crate::prefault::twig_pool_refills;

/// How many twigs this process opened without a pooled leaf tree.
pub fn twig_pool_misses() -> u64 {
    TWIG_POOL_MISSES.load(std::sync::atomic::Ordering::Relaxed)
}

impl std::fmt::Debug for QmdbCompatTree {
    /// Summary only. The leaf set is the whole world state, so printing it would
    /// turn a stray `{:?}` into a memory event — and the root is not included
    /// either, because reading it rebuilds the upper tree and a debug format
    /// should not cost that.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QmdbCompatTree")
            .field("leaves", &self.len())
            .field("next_slot", &self.next_slot())
            .finish_non_exhaustive()
    }
}

impl Default for QmdbCompatTree {
    fn default() -> Self {
        Self::new()
    }
}

impl Clone for QmdbCompatTree {
    /// [`QmdbCompatTree::try_clone`], panicking only when a file-backed
    /// tree's entry file cannot be reopened (no descriptor left). A heap
    /// tree's clone is a full, writable copy; a file-backed tree's clone is
    /// read-only (see `try_clone`).
    fn clone(&self) -> Self {
        self.try_clone().expect("the entry file could not be reopened for a clone")
    }
}

impl QmdbCompatTree {
    /// A copy of this tree. A heap tree's copy is independent and writable.
    /// A file-backed tree's copy is a second, read-only handle on the same
    /// entry file: it answers roots, proofs and reads as the original stood,
    /// but every operation that would append to or cut the file (`set`,
    /// `apply_sorted_ops*`, `apply_undo` past the cursor, a flush of the
    /// original's unwritten tail) returns an error instead. It carries no
    /// truncation guard: the guard belongs to the original's read view.
    pub fn try_clone(&self) -> std::io::Result<Self> {
        Ok(Self {
            entries: self.entries.try_clone()?,
            index: self.index.clone(),
            twigs: self.twigs.clone(),
            next_slot: self.next_slot,
            recording: self.recording.clone(),
            upper: std::sync::Mutex::new(self.upper.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone()),
            evicted_below: self.evicted_below,
            truncation_guard: None,
            spare_twig_nodes: Vec::new(),
            retired_sorted: (0, Vec::new()),
            ceiling_base: self.ceiling_base,
            fast_parts: None,
        })
    }
}

impl QmdbCompatTree {
    pub fn new() -> Self {
        Self {
            entries: Entries::Heap(Vec::new()),
            index: KeyIndex::default(),
            twigs: Vec::new(),
            next_slot: 0,
            recording: None,
            upper: std::sync::Mutex::new(UpperTree::default()),
            evicted_below: 0,
            truncation_guard: None,
            spare_twig_nodes: Vec::new(),
            retired_sorted: (0, Vec::new()),
            ceiling_base: None,
            fast_parts: None,
        }
    }

    /// Moves the entries into the append-only file at `path` (created, or
    /// truncated), and appends there from now on. `docs/QMDB_ENTRY_LOG.md`.
    /// The whole entry set is written once; a tree restored from a
    /// checkpoint pays that at startup.
    ///
    /// A slot that keeps only its leaf hash (a tree rebuilt from a compacted
    /// tree's snapshot) is written to `entries.log` as an empty placeholder
    /// record, and its twig as a relocated group that holds the hash, so the
    /// file tree reads the same leaves.
    pub fn set_entry_file(&mut self, path: &std::path::Path) -> std::io::Result<()> {
        self.fast_parts = None;
        let mut file = crate::entry_store::FileEntries::create(path)?;
        file.reserve(self.entries.len());
        let mut hash_only_twigs = std::collections::BTreeSet::new();
        for slot in 0..self.entries.len() {
            match self.entries.read(slot) {
                SlotRef::Payload(key, value) => file.push(key, value)?,
                SlotRef::HashOnly(hash) => {
                    file.push_hash_only(hash)?;
                    // A full twig's hash-only slots move into a relocated
                    // group (the compacted twig's own layout); the partial
                    // twig's stay in the log as hash-only records.
                    if (slot / TWIG_SIZE + 1) * TWIG_SIZE <= self.entries.len() {
                        hash_only_twigs.insert(slot / TWIG_SIZE);
                    }
                }
            }
            if !self.entries.is_active(slot) {
                file.set_active(slot, false);
            }
        }
        file.sync()?;
        for twig in hash_only_twigs {
            if self.twigs[twig].leaves_dropped {
                file.append_group(file.dead_twig_group(twig, self.twigs[twig].leaf_root)?)?;
                continue;
            }
            let group = file.build_group(twig, |slot| match self.entries.read(slot) {
                SlotRef::HashOnly(hash) => Some(*hash),
                SlotRef::Payload(..) => None,
            })?;
            if twig_leaf_root(&group.leaves) != self.twigs[twig].leaf_root {
                return Err(std::io::Error::other(format!("twig {twig}'s relocated group does not hash to its leaf root")));
            }
            file.append_group(group)?;
        }
        self.entries = Entries::File(file);
        Ok(())
    }

    /// `slot`'s read-view location (`crate::entry_view`): the byte offset of
    /// its record (`[key 32][len u32 LE][value]`) in `entries.log`, or, bit 39
    /// set, of its key in `entries.relocated`; `None` in the heap, past the
    /// last slot, or for a hash-only slot. A record's bytes never change once
    /// appended; a truncation (`apply_undo`) removes them after telling the
    /// [`TruncationGuard`], and a compaction moves them (`compact_twigs`'s
    /// moves) before its old range is punched.
    pub fn entry_offset(&self, slot: u64) -> Option<u64> {
        self.entries.file_offset(usize::try_from(slot).ok()?)
    }

    /// A reader of every slot's offset that needs no lock on the tree
    /// (`crate::offsets`); `None` in the heap. Bit 63 of an offset names
    /// `entries.relocated`. The reader follows this tree, not a clone of it.
    pub fn entry_offsets_reader(&self) -> Option<crate::offsets::OffsetsReader> {
        self.entries.offsets_reader()
    }

    /// Every live entry's key and read-view location, in slot order; `None` in
    /// the heap. What a read view over the entry files is built from.
    pub fn live_entry_offsets(&self) -> Option<Vec<(Hash, u64)>> {
        self.entries.file_path()?;
        let mut out = Vec::with_capacity(self.index.len());
        for slot in 0..self.entries.len() {
            if self.entries.is_active(slot) {
                out.push((self.entries.key(slot), self.entries.file_offset(slot)?));
            }
        }
        Some(out)
    }

    /// Installs (or removes) the guard told before the entry file is cut.
    pub fn set_truncation_guard(&mut self, guard: Option<std::sync::Arc<dyn TruncationGuard>>) {
        self.truncation_guard = guard;
    }

    /// Where the entries live on disk, if they do.
    pub fn entry_file(&self) -> Option<&std::path::Path> {
        self.entries.file_path()
    }

    /// The active bits, one per slot, 64 to a word: with `next_slot` and the
    /// entry file, everything a restart needs (`from_entry_file`).
    pub fn active_bits(&self) -> Vec<u64> {
        self.entries.active_bits()
    }

    /// Rebuilds the tree from the entry file at `path`, keeping at most
    /// `next_slot` records (a torn or surplus tail is dropped and the file
    /// shortened), with `active` saying which slots are live. Every record
    /// is hashed once, on the worker pool when the `rayon` feature is on;
    /// the twigs and the key index follow. Returns the tree and the number
    /// of slots it holds (less than `next_slot` only if the file was short).
    pub fn from_entry_file(
        path: &std::path::Path,
        next_slot: u64,
        active: &[u64],
    ) -> Result<(Self, u64), QmdbSnapshotError> {
        Self::from_entry_file_mode(path, next_slot, active, false)
    }

    /// Reconstructs a historical prefix without truncating entries after it.
    pub fn from_entry_file_readonly(
        path: &std::path::Path,
        next_slot: u64,
        active: &[u64],
    ) -> Result<(Self, u64), QmdbSnapshotError> {
        Self::from_entry_file_mode(path, next_slot, active, true)
    }

    fn from_entry_file_mode(
        path: &std::path::Path,
        next_slot: u64,
        active: &[u64],
        readonly: bool,
    ) -> Result<(Self, u64), QmdbSnapshotError> {
        let opened = if readonly {
            crate::entry_store::FileEntries::open_existing_readonly(path, next_slot, active)
        } else {
            crate::entry_store::FileEntries::open_existing(path, next_slot, active)
        };
        let (file, kept) = opened
            .map_err(|e| QmdbSnapshotError::EntryFile(e.to_string()))?;
        let entries = Entries::File(file);
        let n = kept as usize;
        let full = n / TWIG_SIZE;
        // Each twig from its own records on its own task: the leaves batched
        // across the SIMD lanes, the bits from the active flags, one hash of
        // the bit set. Full twigs keep only their roots (a proof or a
        // truncation rehashes one, `hydrate`); the partial last twig keeps its
        // nodes for the appends.
        let build = |twig_id: usize| -> Twig {
            if let Some(leaf_root) = entries.dead_twig_root(twig_id) {
                return Twig::root_only(leaf_root);
            }
            let base = twig_id * TWIG_SIZE;
            let filled = (n - base).min(TWIG_SIZE);
            let nodes = twig_leaf_nodes(&entries, twig_id, filled);
            let mut bits = [0u8; BITS_BYTES];
            for local in 0..filled {
                if entries.is_active(base + local) {
                    bits[local / 8] |= 1 << (local % 8);
                }
            }
            let leaf_root = nodes[1];
            let bits_root = hash_bits(&bits);
            Twig {
                nodes: (twig_id >= full).then_some(nodes),
                leaf_root,
                bits,
                bits_root,
                root: hash_node(&leaf_root, &bits_root),
                last_retired_at: 0,
                leaves_dropped: false,
            }
        };
        #[cfg(feature = "rayon")]
        let twigs: Vec<Twig> = {
            use rayon::prelude::*;
            (0..n.div_ceil(TWIG_SIZE)).into_par_iter().map(build).collect()
        };
        #[cfg(not(feature = "rayon"))]
        let twigs: Vec<Twig> = (0..n.div_ceil(TWIG_SIZE)).map(build).collect();
        let mut tree = Self {
            entries,
            index: KeyIndex::default(),
            twigs,
            next_slot: kept,
            recording: None,
            upper: std::sync::Mutex::new(UpperTree::default()),
            evicted_below: full,
            truncation_guard: None,
            spare_twig_nodes: Vec::new(),
            retired_sorted: (0, Vec::new()),
            ceiling_base: None,
            fast_parts: None,
        };
        for slot in 0..n {
            if tree.entries.is_active(slot) && tree.entries.is_hash_only(slot) {
                return Err(QmdbSnapshotError::ActiveHashOnly { slot: slot as u64 });
            }
            if tree.entries.is_active(slot)
                && tree
                    .index
                    .insert(tree.entries.key(slot), slot as u64, |s| tree.entries.key(s as usize))
                    .map_err(|e| QmdbSnapshotError::Index(e.to_string()))?
                    .is_some()
            {
                return Err(QmdbSnapshotError::DuplicateActiveKey(tree.entries.key(slot)));
            }
        }
        Ok((tree, kept))
    }

    /// Makes the entry file's appends durable (nothing to do in the heap).
    pub fn sync_entries(&mut self) -> std::io::Result<()> {
        self.entries.sync()
    }

    /// Writes the entry file's pending appends and returns a handle whose
    /// `sync_data` makes them durable, for a caller that will fsync outside
    /// the lock this tree lives under; `None` in the heap.
    pub fn flush_entries_for_sync(&mut self) -> std::io::Result<Option<std::fs::File>> {
        self.entries.flush_for_sync()
    }

    /// The entry file's pending appends, handed to a writer that runs
    /// outside the lock this tree lives under (`N42_QMDB_ENTRY_FLUSH_OFFLOCK`):
    /// what [`Self::flush_entries_for_sync`] would write, unwritten yet;
    /// [`crate::entry_store::OffLockWrite::write_and_sync`] writes and
    /// fsyncs it. `None` in the heap.
    pub fn take_unwritten_entries(&mut self) -> std::io::Result<Option<crate::entry_store::OffLockWrite>> {
        self.entries.take_unwritten()
    }

    pub fn next_slot(&self) -> u64 {
        self.next_slot
    }

    pub fn len(&self) -> usize {
        self.index.len()
    }

    pub fn is_empty(&self) -> bool {
        self.index.is_empty()
    }

    /// Bytes the key index's tables hold (the index is the tree's largest
    /// structure per live key).
    pub fn index_bytes(&self) -> usize {
        self.index.memory_bytes()
    }

    /// The entry store's size ([`crate::entry_store::EntryStoreStats`]): a
    /// few counters, the index's length as the live slots (it names every
    /// active slot once) and its table sizes -- nothing linear in the slots.
    pub fn entry_stats(&self) -> crate::entry_store::EntryStoreStats {
        crate::entry_store::EntryStoreStats { index_bytes: self.index_bytes() as u64, ..self.entries.stats(self.index.len()) }
    }

    pub fn get(&self, key: &Hash) -> Option<&[u8]> {
        self.index
            .get(key, |slot| self.entries.key(slot as usize))
            .map(|slot| self.entries.value(slot as usize))
    }

    /// Generate a gov5-compatible membership proof for an active key.
    pub fn prove(&self, key: &Hash) -> Option<QmdbProof> {
        let slot = self.index.get(key, |slot| self.entries.key(slot as usize))?;
        let twig_id = slot as usize / TWIG_SIZE;
        let local = slot as usize % TWIG_SIZE;
        let twig = &self.twigs[twig_id];

        // An evicted twig's nodes are rehashed from its entries for the proof
        // and dropped again.
        let scratch;
        let nodes: &[Hash; 2 * TWIG_SIZE] = match twig.nodes.as_ref() {
            Some(nodes) => nodes,
            None => {
                scratch = twig_leaf_nodes(&self.entries, twig_id, TWIG_SIZE);
                if scratch[1] != twig.leaf_root {
                    debug_assert!(false, "twig {twig_id}'s entries do not hash to its leaf root");
                    return None;
                }
                &scratch
            }
        };
        let mut twig_path = [NULL_HASH; TWIG_HEIGHT];
        let mut node = TWIG_SIZE + local;
        for sibling in &mut twig_path {
            *sibling = nodes[node ^ 1];
            node >>= 1;
        }

        // Bring the cached upper tree up to date, then read the siblings from it.
        self.root();
        let upper = self.upper.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let cap = upper.cap;
        let mut upper_path = Vec::with_capacity(cap.trailing_zeros() as usize);
        let mut upper_node = cap + twig_id;
        while upper_node > 1 {
            upper_path.push(upper.nodes[upper_node ^ 1]);
            upper_node >>= 1;
        }
        drop(upper);

        Some(QmdbProof {
            key: *key,
            value: self.entries.value(slot as usize).to_vec(),
            slot,
            twig_path,
            active_bits: twig.bits,
            upper_path,
        })
    }

    /// Append a new frozen leaf, deactivating an earlier live slot for `key`.
    ///
    /// The one-at-a-time path (genesis, tests, vectors). A refused write to the
    /// entry file is [`QmdbOperationError::Store`] and a full key-index shard is
    /// [`QmdbOperationError::Index`], the same errors the block path
    /// (`apply_sorted_ops`) reports; after either the tree has lost its state
    /// and must not be used for another root.
    pub fn set(&mut self, key: Hash, value: Vec<u8>) -> Result<(), QmdbOperationError> {
        self.upper_stale();
        self.fast_parts = None;
        if let Some(old_slot) = self.index.get(&key, |slot| self.entries.key(slot as usize)) {
            self.record_deactivation(old_slot);
            self.deactivate(old_slot);
        }
        if let Some(record) = self.recording.as_mut() {
            record.appended_keys.push(key);
        }
        let slot = self.next_slot;
        self.next_slot += 1;
        let twig_id = (slot as usize) / TWIG_SIZE;
        let local = (slot as usize) % TWIG_SIZE;
        self.ensure_twig(twig_id);
        self.twigs[twig_id].set_leaf(local, hash_leaf(&key, &value));
        self.twigs[twig_id].set_active(local, true);
        // A write the entry file refuses is a node that has lost its state.
        self.entries.push(key, value).map_err(|e| QmdbOperationError::Store(e.to_string()))?;
        // A shard past its limit refuses the key rather than panicking.
        self.index
            .insert(key, slot, |slot| self.entries.key(slot as usize))
            .map_err(|e| QmdbOperationError::Index(e.to_string()))?;
        Ok(())
    }

    /// Deactivate a key without erasing its frozen leaf.
    pub fn delete(&mut self, key: &Hash) -> bool {
        self.upper_stale();
        self.fast_parts = None;
        let Some(slot) = self.index.remove(key, |slot| self.entries.key(slot as usize)) else {
            return false;
        };
        self.record_deactivation(slot);
        self.deactivate(slot);
        true
    }

    /// Begins capturing an undo record for the operations that follow — one
    /// block's worth. A record already being captured is discarded.
    pub fn start_undo_recording(&mut self) {
        self.fast_parts = None;
        self.recording = Some(BlockUndo {
            prev_next_slot: self.next_slot,
            entries: Vec::new(),
            appended_keys: Vec::new(),
            slots_only: self.entries.file_path().is_some(),
            slots: Vec::new(),
        });
    }

    /// The slot that holds `key`'s live entry, if any: a probe of the key
    /// index and nothing else (no tree move, no record read beyond the key
    /// comparisons the index makes).
    pub fn slot_of(&self, key: &Hash) -> Option<u64> {
        self.index.get(key, |slot| self.entries.key(slot as usize))
    }

    /// Whether `slot` is live, `None` past the cursor.
    pub fn slot_active(&self, slot: u64) -> Option<bool> {
        let slot = usize::try_from(slot).ok()?;
        (slot < self.entries.len()).then(|| self.entries.is_active(slot))
    }

    /// Ends the capture and returns the block's record, or `None` if recording
    /// was never started.
    pub fn stop_undo_recording(&mut self) -> Option<BlockUndo> {
        self.recording.take()
    }

    /// Like [`Self::apply_sorted_ops`], returning the record that undoes it.
    pub fn apply_sorted_ops_recorded(
        &mut self,
        operations: impl IntoIterator<Item = QmdbOperation>,
    ) -> Result<(Hash, BlockUndo), QmdbOperationError> {
        self.apply_sorted_ops_recorded_phased(operations).map(|(root, undo, _)| (root, undo))
    }

    /// [`Self::apply_sorted_ops_recorded`] on operations the caller keeps (a
    /// block record re-applies them after a revert): values are copied into
    /// the entry store, so the operations need not be cloned first. Unsorted
    /// operations are sorted in a copy.
    pub fn apply_sorted_slice_recorded(
        &mut self,
        operations: &[QmdbOperation],
    ) -> Result<(Hash, BlockUndo), QmdbOperationError> {
        self.start_undo_recording();
        match self.apply_sorted_slice_phased(operations) {
            Ok((root, _)) => Ok((root, self.recording.take().unwrap_or_default())),
            Err(error) => {
                // A refused batch mutates nothing, so there is nothing to undo.
                self.recording = None;
                Err(error)
            }
        }
    }

    /// [`Self::apply_sorted_ops_recorded`], reporting where the time went.
    pub fn apply_sorted_ops_recorded_phased(
        &mut self,
        operations: impl IntoIterator<Item = QmdbOperation>,
    ) -> Result<(Hash, BlockUndo, ApplyPhases), QmdbOperationError> {
        self.start_undo_recording();
        let (root, phases) = match self.apply_sorted_ops_phased(operations) {
            Ok(done) => done,
            Err(error) => {
                // A refused batch mutates nothing, so there is nothing to undo.
                self.recording = None;
                return Err(error);
            }
        };
        let undo = self.recording.take().unwrap_or_default();
        Ok((root, undo, phases))
    }

    /// Rolls the tree back across one block, using that block's undo record.
    ///
    /// Reverting deeper means applying records newest first. Afterwards the
    /// root equals, byte for byte, the root the tree had immediately before the
    /// block — and re-applying the same operations lands on the same slots.
    ///
    /// Nothing is mutated until every check has passed, so a refused record
    /// leaves the tree exactly as it was.
    pub fn apply_undo(&mut self, undo: &BlockUndo) -> Result<(), QmdbUndoError> {
        self.upper_stale();
        // `N42_QMDB_APPLY_FAST`: the delta parts describe only the apply
        // just made; any other change to the tree drops them.
        self.fast_parts = None;
        if self.recording.is_some() {
            return Err(QmdbUndoError::RecordingActive);
        }
        let prev = undo.prev_next_slot;
        if prev > self.next_slot {
            return Err(QmdbUndoError::Ahead {
                prev,
                next: self.next_slot,
            });
        }
        // A cut into a compacted twig, or a revival of a slot that kept only
        // its leaf hash, is refused before anything changes: neither can
        // happen to a record inside the undo horizon compaction respects.
        if let Entries::File(file) = &self.entries
            && prev < self.next_slot
            && let Some(twig) = file.last_relocated_twig().filter(|twig| ((twig + 1) * TWIG_SIZE) as u64 > prev)
        {
            return Err(QmdbUndoError::RelocatedTwig { prev, twig });
        }
        if let Some(slot) = undo.retired_slots().find(|slot| *slot < prev && self.entries.is_hash_only(*slot as usize)) {
            return Err(QmdbUndoError::HashOnlySlot { slot });
        }
        // Revivals below the cursor must name what the slot actually holds:
        // a record from another history would otherwise revive the wrong key.
        if undo.slots_only {
            // No content to compare; the record's appended keys bind it to
            // this history instead: every slot it says the block appended
            // must hold that key.
            for (i, key) in undo.appended_keys.iter().enumerate() {
                let slot = prev + i as u64;
                if slot >= self.next_slot || self.entries.key(slot as usize) != *key {
                    return Err(QmdbUndoError::EntryMismatch { slot });
                }
            }
        } else {
            for entry in undo.entries.iter().filter(|entry| entry.slot < prev) {
                let slot = entry.slot as usize;
                if self.entries.payload(slot) != Some((&entry.key, entry.value.as_slice())) {
                    return Err(QmdbUndoError::EntryMismatch { slot: entry.slot });
                }
            }
        }

        // Twigs that lost leaves recompute; twigs that only regained live
        // slots rehash their bit set.
        let mut touched_twigs = std::collections::BTreeSet::new();
        let mut revived_twigs = std::collections::BTreeSet::new();

        // The twigs that survive the truncation. The boundary twig, if `prev`
        // cuts through it, has its leaves nulled: bring back its nodes first
        // if they were evicted, so a refusal still leaves the tree unchanged.
        let twigs_remaining = if prev == 0 {
            0
        } else {
            ((prev - 1) as usize) / TWIG_SIZE + 1
        };
        if prev < self.next_slot && !(prev as usize).is_multiple_of(TWIG_SIZE) {
            self.hydrate(prev as usize / TWIG_SIZE).map_err(QmdbUndoError::Hydrate)?;
        }

        // 1. Truncate the block's appends: drop their index mappings, and in
        //    the boundary twig clear their bits and null their leaves.
        for slot in prev..self.next_slot {
            if self.entries.is_active(slot as usize) {
                let key = self.entries.key(slot as usize);
                let key_at = |slot: u64| self.entries.key(slot as usize);
                if self.index.get(&key, key_at) == Some(slot) {
                    self.index.remove(&key, |slot| self.entries.key(slot as usize));
                }
            }
            let twig_id = (slot as usize) / TWIG_SIZE;
            if twig_id >= twigs_remaining {
                continue;
            }
            let local = (slot as usize) % TWIG_SIZE;
            let twig = &mut self.twigs[twig_id];
            twig.set_leaf_unchecked(local, NULL_HASH);
            twig.bits[local / 8] &= !(1 << (local % 8));
            touched_twigs.insert(twig_id);
        }
        if let (true, Some(guard), Some(new_len)) =
            (prev < self.next_slot, &self.truncation_guard, self.entries.file_offset(prev as usize))
        {
            guard.before_truncate(new_len);
        }
        self.entries.truncate(prev as usize).map_err(|e| QmdbUndoError::Store(e.to_string()))?;
        self.next_slot = prev;

        // 2. Drop twigs the truncation emptied entirely.
        self.twigs.truncate(twigs_remaining);
        self.evicted_below = self.evicted_below.min(twigs_remaining);

        // 3. Revive the slots the block deactivated. Only those below the
        //    cursor: a slot the block both appended and killed is gone with
        //    the truncation.
        let revived: Vec<(u64, Hash)> = if undo.slots_only {
            undo.slots.iter().filter(|slot| **slot < prev).map(|slot| (*slot, self.entries.key(*slot as usize))).collect()
        } else {
            undo.entries.iter().filter(|entry| entry.slot < prev).map(|entry| (entry.slot, entry.key)).collect()
        };
        for (slot, key) in revived {
            self.entries.set_active(slot as usize, true);
            // After the truncation: a refusal here leaves the tree half
            // reverted, reported as a store failure (which poisons the forest).
            self.index.insert(key, slot, |slot| self.entries.key(slot as usize)).map_err(|e| QmdbUndoError::Store(e.to_string()))?;
            let twig_id = (slot as usize) / TWIG_SIZE;
            let local = (slot as usize) % TWIG_SIZE;
            self.twigs[twig_id].bits[local / 8] |= 1 << (local % 8);
            revived_twigs.insert(twig_id);
        }

        for twig_id in &touched_twigs {
            self.twigs[*twig_id].recompute();
        }
        for twig_id in revived_twigs.difference(&touched_twigs) {
            self.twigs[*twig_id].rehash_bits();
        }
        Ok(())
    }

    /// Captures a slot's pre-deactivation state into the active record.
    fn record_deactivation(&mut self, slot: u64) {
        let slots_only = match self.recording.as_ref() {
            Some(record) => record.slots_only,
            None => return,
        };
        if slots_only {
            if let Some(record) = self.recording.as_mut() {
                record.slots.push(slot);
            }
            return;
        }
        // A slot being retired is live, so it has its payload.
        let entry =
            UndoEntry { slot, key: self.entries.key(slot as usize), value: self.entries.value(slot as usize).to_vec() };
        if let Some(record) = self.recording.as_mut() {
            record.entries.push(entry);
        }
    }

    /// Apply one block's mutations in the exact deterministic order used by gov5. Duplicates are
    /// rejected before the tree is changed so a malformed conversion cannot partially mutate it.
    pub fn apply_sorted_ops(
        &mut self,
        operations: impl IntoIterator<Item = QmdbOperation>,
    ) -> Result<Hash, QmdbOperationError> {
        self.apply_sorted_ops_phased(operations).map(|(root, _)| root)
    }

    /// [`Self::apply_sorted_ops`], reporting where the time went.
    pub fn apply_sorted_ops_phased(
        &mut self,
        operations: impl IntoIterator<Item = QmdbOperation>,
    ) -> Result<(Hash, ApplyPhases), QmdbOperationError> {
        let at = std::time::Instant::now();
        let mut operations = operations.into_iter().collect::<Vec<_>>();
        // Callers that sort (`sorted_operations_from_execution`) pay the
        // check, not a second sort: 12 ms of a 147,000-operation block.
        if !operations.is_sorted_by_key(|operation| operation.key) {
            operations.sort_unstable_by_key(|operation| operation.key);
        }
        let sort_us = at.elapsed().as_micros() as u64;
        let (root, mut phases) = self.apply_sorted_slice_phased(&operations)?;
        phases.sort_us += sort_us;
        Ok((root, phases))
    }

    /// [`Self::apply_sorted_ops_phased`] on borrowed operations: the values
    /// are copied into the entry store. Unsorted operations are sorted in a
    /// copy first.
    pub fn apply_sorted_slice_phased(
        &mut self,
        operations: &[QmdbOperation],
    ) -> Result<(Hash, ApplyPhases), QmdbOperationError> {
        if !operations.is_sorted_by_key(|operation| operation.key) {
            let mut sorted = operations.to_vec();
            sorted.sort_unstable_by_key(|operation| operation.key);
            return self.apply_sorted_slice_phased(&sorted);
        }
        self.apply_sorted_leaf_ops(operations)
    }

    /// [`Self::apply_sorted_slice_recorded`] on a block's operations in one
    /// arena ([`QmdbOps`]), which a block record keeps for a re-apply after
    /// a revert. Unsorted operations are sorted in a copy.
    pub fn apply_ops_recorded(&mut self, operations: &QmdbOps) -> Result<(Hash, BlockUndo), QmdbOperationError> {
        self.apply_ops_recorded_phased(operations).map(|(root, undo, _)| (root, undo))
    }

    /// [`Self::apply_ops_recorded`], also answering where the apply spent
    /// its time.
    pub fn apply_ops_recorded_phased(
        &mut self,
        operations: &QmdbOps,
    ) -> Result<(Hash, BlockUndo, ApplyPhases), QmdbOperationError> {
        self.start_undo_recording();
        match self.apply_ops_phased(operations) {
            Ok((root, phases)) => Ok((root, self.recording.take().unwrap_or_default(), phases)),
            Err(error) => {
                // A refused batch mutates nothing, so there is nothing to undo.
                self.recording = None;
                Err(error)
            }
        }
    }

    /// [`Self::apply_ops_recorded_phased`] with the operations' leaf hashes
    /// computed ahead ([`LeafHashes::of`], off whatever lock the caller holds
    /// the tree under). Hashes that do not belong to `operations` -- another
    /// immutable operation set -- are ignored and the
    /// leaves hashed here, as without them; the root is the same either way.
    pub fn apply_ops_recorded_phased_with(
        &mut self,
        operations: &QmdbOps,
        leaves: Option<&LeafHashes>,
    ) -> Result<(Hash, BlockUndo, ApplyPhases), QmdbOperationError> {
        let leaves = leaves.filter(|leaves| operations.is_sorted() && leaves.belongs_to(operations));
        let Some(leaves) = leaves else { return self.apply_ops_recorded_phased(operations) };
        self.start_undo_recording();
        match self.apply_sorted_leaf_ops_with(operations, Some(&leaves.hashes)) {
            Ok((root, phases)) => Ok((root, self.recording.take().unwrap_or_default(), phases)),
            Err(error) => {
                self.recording = None;
                Err(error)
            }
        }
    }

    /// [`Self::apply_sorted_slice_phased`] on a [`QmdbOps`].
    pub fn apply_ops_phased(&mut self, operations: &QmdbOps) -> Result<(Hash, ApplyPhases), QmdbOperationError> {
        if !operations.is_sorted() {
            let mut sorted = operations.clone();
            sorted.sort();
            return self.apply_ops_phased(&sorted);
        }
        self.apply_sorted_leaf_ops(operations)
    }

    /// The block apply on sorted operations, whichever form holds them.
    fn apply_sorted_leaf_ops<O: LeafOps + ?Sized>(&mut self, operations: &O) -> Result<(Hash, ApplyPhases), QmdbOperationError> {
        self.apply_sorted_leaf_ops_with(operations, None)
    }

    /// [`Self::apply_sorted_leaf_ops`], with the leaf hashes already
    /// computed when `pre` holds them (one per operation, checked by the
    /// caller).
    fn apply_sorted_leaf_ops_with<O: LeafOps + ?Sized>(
        &mut self,
        operations: &O,
        pre: Option<&[Option<Hash>]>,
    ) -> Result<(Hash, ApplyPhases), QmdbOperationError> {
        let mut phases = ApplyPhases::default();
        // `N42_CEILING_SKIP_ROOT`: block applies only, the first one taking
        // the base its stand-in roots derive from while the tree's hashes
        // are still real.
        let ceiling = self.recording.is_some() && ceiling_skip_root();
        if ceiling && self.ceiling_base.is_none() {
            let base = (self.next_slot, self.root());
            self.ceiling_base = Some(base);
        }
        // Whether the upper tree was in step with the twigs as the apply
        // began; it is not from here until the apply's root is read, so an
        // apply that fails half way leaves the next one the full scan.
        let upper_synced = {
            let upper = self.upper.get_mut().unwrap_or_else(std::sync::PoisonError::into_inner);
            std::mem::replace(&mut upper.synced, false)
        };
        let old_twigs = self.twigs.len();
        let faults_at = crate::prefault::thread_faults();
        let at = std::time::Instant::now();
        // `N42_QMDB_APPLY_FAST`: the last apply's delta parts never outlive
        // it; this apply's prep, built ahead or here (`apply_fast`), when the
        // fast path takes the block -- its duplicate check done with it.
        self.fast_parts = None;
        let mut fast = self.fast_prep(operations, ceiling, cfg!(feature = "rayon") && parallel_apply() && pooled(operations.op_count()));
        if fast.is_none()
            && let Some(i) = first_duplicate(operations)
        {
            return Err(QmdbOperationError::DuplicateKey(*operations.op_key(i - 1)));
        }
        let count = operations.op_count();
        phases.ops = count;
        phases.sort_us = at.elapsed().as_micros() as u64;
        if let Some(prep) = fast.as_deref() {
            phases.apply_fast = true;
            phases.prep_ahead = prep.ahead;
            phases.prep_us = prep.build_us;
        }
        // The same mutations as `set`/`delete` one after another, with the
        // hashing taken out of the sequence. Per operation those hash a leaf,
        // walk eleven nodes to the twig root, rehash the twig's whole bit set,
        // and do the bit set again for the slot being retired -- about fifteen
        // blake3 calls, all sequential; a 163,000-transfer block is ~326,000
        // operations and its root cost ~100 ms on the importer's critical
        // path. Here the leaf hashes are computed up front on the worker pool,
        // the structural writes are made in order without hashing, and each
        // touched twig is then rehashed once, in parallel: a twig that took
        // new leaves gets one full recompute (one hash per node instead of
        // eleven per leaf), a twig that only retired slots gets its bit set
        // and root. The tree these produce is the tree `set`/`delete` produce,
        // and a test says so operation for operation.
        let at = std::time::Instant::now();
        // The block's temporaries, the last block's with their pages in.
        let mut scratch = crate::prefault::take_apply_scratch(count);
        // A small block stays on this thread whatever the switches say.
        let small = !pooled(count);
        let parallel = cfg!(feature = "rayon") && parallel_apply() && !small;
        let pre = pre.filter(|pre| pre.len() == operations.op_count());
        if pre.is_some() {
            // Hashed ahead, off the caller's lock: only the lookups here.
            let places = parallel.then_some(&mut scratch.at);
            held_slots(&self.index, &self.entries, operations, &mut scratch.held, places);
        } else if ceiling {
            placeholder_leaves(operations, &mut scratch.leaves);
            let places = parallel.then_some(&mut scratch.at);
            held_slots(&self.index, &self.entries, operations, &mut scratch.held, places);
        } else if parallel {
            // The hashes and the lookups beside each other: both are on the
            // pool, and neither waits for the other's stragglers.
            #[cfg(feature = "rayon")]
            {
                let (index, entries) = (&self.index, &self.entries);
                let (leaves, held, places) = (&mut scratch.leaves, &mut scratch.held, &mut scratch.at);
                phases.leaf_hashes_us = rayon::join(
                    || {
                        leaf_hashes(operations, leaves);
                        at.elapsed().as_micros() as u64
                    },
                    || held_slots(index, entries, operations, held, Some(places)),
                )
                .0;
            }
        } else {
            leaf_hashes(operations, &mut scratch.leaves);
            phases.leaf_hashes_us = at.elapsed().as_micros() as u64;
            // The slot each key holds now, looked up on the worker pool: the
            // block's keys are distinct, so no lookup depends on an earlier
            // write of the same block, and the lookups are the random reads
            // of a multi-million-entry index that the serial loop was waiting
            // on.
            held_slots(&self.index, &self.entries, operations, &mut scratch.held, None);
        }
        let crate::prefault::ApplyScratch { leaves, held, pairs: appended, at: places } = &mut scratch;
        let places = &*places;
        let (leaves, held) = (pre.unwrap_or(leaves.as_slice()), &*held);
        phases.leaves_us = at.elapsed().as_micros() as u64;
        let at = std::time::Instant::now();
        // The undo record's entries -- what every retired slot held -- built
        // on the worker pool rather than cloned one at a time in the loop.
        // (`N42_QMDB_APPLY_FAST`: with the retirement, below.)
        if fast.is_none() {
            self.record_undo_lists(count, held);
            phases.undo_us = at.elapsed().as_micros() as u64;
        }
        // Room for the block's appends up front: a rehash of a multi-million
        // entry index in the middle of the block was part of the 75 ms the
        // structural writes took at 147,000 operations.
        self.index.reserve(count);
        self.entries.reserve(count);
        let mut dirty: Vec<u8> = Vec::with_capacity(self.twigs.len() + count / TWIG_SIZE + 2);
        // The slots the block retires, cleared on the worker pool: every
        // entry and every twig checks its own against a bitmap, instead of
        // 133,000 random writes in sequence.
        self.retired_sorted.1.clear();
        // `N42_QMDB_APPLY_FAST`: the undo record's slots, the retirement and
        // the delta's sorted list in one bucketed pass; a declined one
        // (nothing changed) leaves the block to the current code.
        #[cfg(feature = "rayon")]
        let fast_retired = match fast.as_deref_mut() {
            Some(prep) => self.fast_undo_and_retire(prep, held, &mut dirty, &mut phases).ok(),
            None => None,
        };
        #[cfg(not(feature = "rayon"))]
        let fast_retired: Option<Option<Vec<(u64, bool)>>> = None;
        if fast_retired.is_none()
            && let Some(prep) = fast.take()
        {
            // No fast path, so no prep of one (its build time stays in
            // `prep_us`: the duplicate check used it).
            (phases.apply_fast, phases.prep_ahead) = (false, false);
            (*prep).recycle();
            self.record_undo_lists(count, held);
            phases.undo_us = at.elapsed().as_micros() as u64;
        }
        if fast_retired.is_some() {
            // Retired above.
        } else if parallel {
            // The entries' bits and the twigs' are disjoint: beside each other.
            #[cfg(feature = "rayon")]
            {
                let slots = self.entries.len();
                let base = self.next_slot;
                let (entries, twigs, dirty) = (&mut self.entries, &mut self.twigs, &mut dirty);
                // A file store: the slots sorted once and retired a group of
                // twigs to a task, the entries' active words and the twigs'
                // bits together (a twig's slots are 32 whole words); the
                // sorted list is the delta's. The same bits, marks and
                // cursor as the two serial walks
                // (`sorted_retirement_equals_the_serial_one`).
                match entries.active_words_mut() {
                    Some(active) => {
                        let mut sorted = std::mem::take(&mut self.retired_sorted.1);
                        sorted_retired_into(held, &mut sorted);
                        retire_sorted_parallel(active, twigs, dirty, slots as u64, &sorted);
                        self.retired_sorted = (base, sorted);
                    }
                    None => {
                        rayon::join(|| entries.retire(held), || retire_twigs(slots, twigs, dirty, held));
                    }
                }
            }
        } else {
            self.entries.retire(held);
            retire_twigs(self.entries.len(), &mut self.twigs, &mut dirty, held);
        }
        phases.retire_us = at.elapsed().as_micros() as u64;
        let faults_writes = crate::prefault::thread_faults();
        phases.prep_faults = faults_writes.saturating_sub(faults_at);
        let at = std::time::Instant::now();
        // The structural writes one structure at a time, each in the
        // operations' order, so the faults are counted per structure: the
        // result is what `append_deferred` per operation leaves.
        let appends = |i: usize| match (operations.op_value(i), leaves[i]) {
            (Some(value), Some(leaf)) => Some((value, leaf)),
            _ => None,
        };
        // The appends' index entries, inserted per shard afterwards; the
        // block's keys are distinct, so no operation reads one.
        let first_slot = self.next_slot;
        // `N42_QMDB_APPLY_FAST`: the writes from the prep, keeping the
        // offsets they wrote for the delta.
        #[cfg_attr(not(feature = "rayon"), allow(unused_mut))]
        let mut fast_offsets = None;
        let pushed_in_parallel = if parallel {
            match fast.as_deref_mut() {
                #[cfg(feature = "rayon")]
                Some(prep) => self.fast_apply_writes(operations, leaves, appended, &mut dirty, &mut phases, prep).map(|(pushed, offsets)| {
                    fast_offsets = Some(offsets);
                    pushed
                }),
                _ => self.parallel_apply_writes(operations, leaves, appended, &mut dirty, &mut phases),
            }
        } else {
            None
        };
        if pushed_in_parallel.is_none() {
            for i in 0..count {
                if appends(i).is_some() {
                    appended.push((*operations.op_key(i), first_slot + appended.len() as u64));
                }
            }
            phases.writes_pairs_us = at.elapsed().as_micros() as u64;
        }
        let sub_at = std::time::Instant::now();
        let mut faults = faults_writes;
        let mut took = |into: &mut u64| {
            let now = crate::prefault::thread_faults();
            *into += now.saturating_sub(faults);
            faults = now;
        };
        took(&mut phases.tmp_faults);
        let mut append_faults = crate::entry_store::AppendFaults::default();
        let records = (0..count).filter_map(|i| appends(i).map(|(value, _)| (operations.op_key(i), value)));
        let serial_writes = |this: &mut Self, dirty: &mut Vec<u8>, append_faults: &mut crate::entry_store::AppendFaults| {
            this.parallel_writes(operations, leaves, appended, dirty, records.clone(), append_faults)
        };
        let pushed = match pushed_in_parallel {
            Some(pushed) => pushed,
            None => match serial_writes(self, &mut dirty, &mut append_faults) {
            Some((pushed, undo_faults, twigs_faults)) => {
                // The undo keys, the twigs' leaves and the entries were
                // written beside each other, each counting its own thread's
                // faults.
                phases.undo_faults += undo_faults;
                phases.twigs_faults += twigs_faults;
                took(&mut 0);
                phases.writes_entries_us = sub_at.elapsed().as_micros() as u64;
                pushed
            }
            None => {
                if let Some(record) = self.recording.as_mut() {
                    record.appended_keys.extend(appended.iter().map(|(key, _)| *key));
                }
                took(&mut phases.undo_faults);
                phases.writes_undo_us = sub_at.elapsed().as_micros() as u64;
                let sub_at = std::time::Instant::now();
                for (leaf, (_, slot)) in (0..count).filter_map(|i| appends(i).map(|(_, leaf)| leaf)).zip(appended.iter()) {
                    self.set_twig_leaf(*slot, leaf, &mut dirty);
                }
                took(&mut phases.twigs_faults);
                phases.writes_twigs_us = sub_at.elapsed().as_micros() as u64;
                let sub_at = std::time::Instant::now();
                let pushed = self.entries.push_batch(records, &mut append_faults);
                phases.writes_entries_us = sub_at.elapsed().as_micros() as u64;
                pushed
            }
            },
        };
        self.next_slot = first_slot + appended.len() as u64;
        phases.entries_faults = append_faults.entries;
        phases.offsets_faults = append_faults.offsets;
        phases.bits_faults = append_faults.bits;
        pushed.map_err(|e| QmdbOperationError::Store(e.to_string()))?;
        took(&mut 0);
        let sub_at = std::time::Instant::now();
        if parallel {
            // The deletions found on the pool (a transfer block has none),
            // then removed in order as below.
            #[cfg(feature = "rayon")]
            {
                use rayon::prelude::*;
                let deleted: Vec<usize> = held
                    .par_iter()
                    .enumerate()
                    .with_min_len(4096)
                    .filter(|(i, old_slot)| old_slot.is_some() && appends(*i).is_none())
                    .map(|(i, _)| i)
                    .collect();
                for i in deleted {
                    self.index.remove(operations.op_key(i), |slot| self.entries.key(slot as usize));
                }
            }
        } else {
            for (i, old_slot) in held.iter().enumerate() {
                if old_slot.is_some() && appends(i).is_none() {
                    self.index.remove(operations.op_key(i), |slot| self.entries.key(slot as usize));
                }
            }
        }
        took(&mut phases.index_faults);
        phases.writes_remove_us = sub_at.elapsed().as_micros() as u64;
        phases.writes_us = at.elapsed().as_micros() as u64;
        let faults_hash = crate::prefault::thread_faults();
        phases.writes_faults = faults_hash.saturating_sub(faults_writes);
        let at = std::time::Instant::now();
        let entries = &self.entries;
        // The appended keys' slots before the block (the held-slot pass's
        // answers), so the inserts read no key.
        let held_appended = held_of_appended(held, appended.len(), |i| appends(i).is_some());
        let held_appended = &*held_appended;
        if parallel {
            // The index inserts and the twigs' rehash touch disjoint
            // structures: beside each other on the pool.
            #[cfg(feature = "rayon")]
            {
                let (index, twigs, dirty) = (&mut self.index, &mut self.twigs, &dirty);
                // Every operation appends (a transfer block): the lookup's
                // places line up with the pairs, and the held keys' buckets
                // are rewritten where the lookup found them.
                let places = (held_appended.len() == held.len() && places.len() == held.len()).then_some(places);
                let ((indexed, index_us), rehash_us) = rayon::join(
                    || {
                        let key_at = |slot: u64| entries.key(slot as usize);
                        let indexed = match places {
                            Some(places) => index.insert_sorted_known_at(appended, held_appended, places, key_at),
                            None => index.insert_sorted_known(appended, held_appended, key_at),
                        };
                        (indexed, at.elapsed().as_micros() as u64)
                    },
                    || {
                        if !ceiling {
                            rehash_dirty(twigs, dirty);
                        }
                        at.elapsed().as_micros() as u64
                    },
                );
                (phases.index_us, phases.rehash_us) = (index_us, rehash_us);
                indexed.map_err(|e| QmdbOperationError::Index(e.to_string()))?;
            }
            phases.index_faults += crate::prefault::thread_faults().saturating_sub(faults_hash);
        } else {
            self.index
                .insert_sorted_known(appended, held_appended, |slot| entries.key(slot as usize))
                .map_err(|e| QmdbOperationError::Index(e.to_string()))?;
            phases.index_us = at.elapsed().as_micros() as u64;
            phases.index_faults += crate::prefault::thread_faults().saturating_sub(faults_hash);
            let at = std::time::Instant::now();
            if ceiling {
                // N42_CEILING_SKIP_ROOT: no Merkle rehash.
            } else if small {
                rehash_dirty_small(&mut self.twigs, &dirty, first_slot, self.next_slot);
            } else {
                rehash_dirty(&mut self.twigs, &dirty);
            }
            phases.rehash_us = at.elapsed().as_micros() as u64;
        }
        phases.twigs = self.twigs.len();
        phases.dirty_twigs = dirty.iter().filter(|mark| **mark != 0).count();
        let at = std::time::Instant::now();
        let root = match self.ceiling_root() {
            Some(root) if ceiling => root,
            _ => self.root_after_apply(upper_synced, old_twigs, &dirty, small),
        };
        phases.root_us = at.elapsed().as_micros() as u64;
        phases.hash_faults = crate::prefault::thread_faults().saturating_sub(faults_hash);
        crate::prefault::recycle_apply_scratch(scratch);
        if fast.is_some() {
            let retired_len = self.recording.as_ref().map_or(0, BlockUndo::retired_len);
            self.fast_parts =
                Some(apply_fast::FastParts { base: first_slot, retired_len, changed: fast_retired.flatten(), offsets: fast_offsets });
        }
        Ok((root, phases))
    }

    /// The undo record's lists for a block of `count` operations whose keys
    /// held `held`: the retired slots (or, in the heap, the entries they
    /// held) and room for the appended keys.
    fn record_undo_lists(&mut self, count: usize, held: &[Option<u64>]) {
        if let Some(slots_only) = self.recording.as_ref().map(|record| record.slots_only) {
            // The record's lists at their final size in one allocation each,
            // not grown by doubling through the block: every doubling is a
            // copy into fresh pages, faulted on this thread.
            if let Some(record) = self.recording.as_mut() {
                // Lists a released record gave back, or ones the prefault
                // thread wrote through: their pages are in already.
                let (slots, keys) = crate::prefault::take_undo_lists(count);
                if let Some(keys) = keys.filter(|_| record.appended_keys.is_empty()) {
                    record.appended_keys = keys;
                }
                if let Some(slots) = slots.filter(|_| slots_only && record.slots.is_empty()) {
                    record.slots = slots;
                }
                record.appended_keys.reserve_exact(count);
            }
            if slots_only {
                if let Some(record) = self.recording.as_mut() {
                    record.slots.reserve_exact(held.iter().flatten().count());
                    record.slots.extend(held.iter().flatten().copied());
                }
            } else {
                let retired = undo_entries(&self.entries, held);
                if let Some(record) = self.recording.as_mut() {
                    record.entries.extend(retired);
                }
            }
        }
    }

    /// `N42_QMDB_PARALLEL_WRITES=1`: the block apply's three structural
    /// writes -- the undo record's appended keys, the appended slots' twig
    /// leaves and active bits, the entries -- run beside each other on the
    /// worker pool instead of one after another on the applying thread. They
    /// touch disjoint structures, and each is written in the operations'
    /// order as before, so the tree, the undo record and the entry store are
    /// the ones the serial writes leave (`parallel_writes_equal_the_serial_ones`).
    /// The twigs the appends reach are made first, in order, as the serial
    /// loop's `ensure_twig` makes them. `None` (the caller writes serially)
    /// when the switch is off, there is nothing appended, or a twig the
    /// appends reach is evicted (the serial path's case). Returns the entries'
    /// result and the undo's and the twigs' faults.
    #[allow(clippy::type_complexity)]
    fn parallel_writes<'a, O: LeafOps + ?Sized>(
        &mut self,
        operations: &'a O,
        leaves: &[Option<Hash>],
        appended: &[(Hash, u64)],
        dirty: &mut Vec<u8>,
        records: impl Iterator<Item = (&'a Hash, &'a [u8])> + Clone + Send,
        append_faults: &mut crate::entry_store::AppendFaults,
    ) -> Option<(std::io::Result<()>, u64, u64)> {
        #[cfg(feature = "rayon")]
        {
            let (first, last) = (appended.first()?.1, appended.last()?.1);
            if !parallel_writes() || !pooled(operations.op_count()) {
                return None;
            }
            let (first_twig, last_twig) = (first as usize / TWIG_SIZE, last as usize / TWIG_SIZE);
            self.ensure_twig(last_twig);
            if self.twigs.get(first_twig..=last_twig).is_none_or(|twigs| twigs.iter().any(|twig| twig.nodes.is_none())) {
                return None;
            }
            let count = operations.op_count();
            let (recording, twigs, entries) = (&mut self.recording, &mut self.twigs[first_twig..=last_twig], &mut self.entries);
            let ((undo_faults, twigs_faults), pushed) = rayon::join(
                || {
                    rayon::join(
                        || {
                            let at = crate::prefault::thread_faults();
                            if let Some(record) = recording.as_mut() {
                                record.appended_keys.extend(appended.iter().map(|(key, _)| *key));
                            }
                            crate::prefault::thread_faults().saturating_sub(at)
                        },
                        || {
                            let at = crate::prefault::thread_faults();
                            let leaves = (0..count).filter_map(|i| operations.op_value(i).and(leaves[i]));
                            for (leaf, (_, slot)) in leaves.zip(appended.iter()) {
                                let (twig, local) = (*slot as usize / TWIG_SIZE - first_twig, *slot as usize % TWIG_SIZE);
                                let twig = &mut twigs[twig];
                                if let Some(nodes) = twig.nodes.as_deref_mut() {
                                    nodes[TWIG_SIZE + local] = leaf;
                                }
                                twig.bits[local / 8] |= 1 << (local % 8);
                            }
                            crate::prefault::thread_faults().saturating_sub(at)
                        },
                    )
                },
                || entries.push_batch(records, append_faults),
            );
            for twig_id in first_twig..=last_twig {
                mark_dirty(dirty, twig_id, DIRTY_LEAVES);
            }
            PARALLEL_WRITES_RUNS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Some((pushed, undo_faults, twigs_faults))
        }
        #[cfg(not(feature = "rayon"))]
        {
            let _ = (operations, leaves, appended, dirty, records, append_faults);
            None
        }
    }

    /// `N42_QMDB_PARALLEL_APPLY=1`: the block apply's structural writes on
    /// the worker pool, each structure split by position rather than run
    /// whole beside the others ([`Self::parallel_writes`]). The operations
    /// are counted a chunk at a time and every append is given its slot (the
    /// operations' order, as the serial loop gives it); then, beside each
    /// other, the appends' key and slot pairs, the undo record's appended
    /// keys, the twigs' leaves and active bits (a twig to a task) and the
    /// entries (the record bytes copied in pieces) are written. Every
    /// structure ends as the serial writes leave it
    /// (`parallel_apply_equals_the_serial_one`); the twigs' rehash and the
    /// root are the caller's, unchanged. `None` (the caller writes serially,
    /// with nothing written here) when nothing is appended or a twig the
    /// appends reach is evicted. Fills `appended` and marks the touched twigs
    /// in `dirty`; returns the entries' result.
    #[cfg(feature = "rayon")]
    fn parallel_apply_writes<O: LeafOps + ?Sized>(
        &mut self,
        operations: &O,
        leaves: &[Option<Hash>],
        appended: &mut Vec<(Hash, u64)>,
        dirty: &mut Vec<u8>,
        phases: &mut ApplyPhases,
    ) -> Option<std::io::Result<()>> {
        use rayon::prelude::*;
        let at = std::time::Instant::now();
        let count = operations.op_count();
        let appends = |i: usize| operations.op_value(i).is_some() && leaves[i].is_some();
        let chunk_range = |chunk: usize| chunk * LEAF_CHUNK..((chunk + 1) * LEAF_CHUNK).min(count);
        let chunks = count.div_ceil(LEAF_CHUNK);
        let counts: Vec<usize> = (0..chunks).into_par_iter().map(|chunk| chunk_range(chunk).filter(|&i| appends(i)).count()).collect();
        let total: usize = counts.iter().sum();
        if total == 0 {
            return None;
        }
        let first_slot = self.next_slot;
        let (first_twig, last_twig) = (first_slot as usize / TWIG_SIZE, (first_slot as usize + total - 1) / TWIG_SIZE);
        self.ensure_twig(last_twig);
        if self.twigs.get(first_twig..=last_twig).is_none_or(|twigs| twigs.iter().any(|twig| twig.nodes.is_none())) {
            return None;
        }
        // The operation behind every append, in order; none to list when
        // every operation appends (a block of transfers): the `k`th append
        // is then the `k`th operation.
        let mut append_ops = if total < count { vec![0usize; total] } else { Vec::new() };
        if total < count {
            let mut rest = append_ops.as_mut_slice();
            let mut pieces = Vec::with_capacity(chunks);
            for (chunk, n) in counts.iter().enumerate() {
                let (head, tail) = std::mem::take(&mut rest).split_at_mut(*n);
                pieces.push((chunk, head));
                rest = tail;
            }
            pieces.into_par_iter().for_each(|(chunk, out)| {
                for (slot, i) in out.iter_mut().zip(chunk_range(chunk).filter(|&i| appends(i))) {
                    *slot = i;
                }
            });
        }
        phases.writes_pairs_us = at.elapsed().as_micros() as u64;
        let append_ops = append_ops.as_slice();
        let op_of = |k: usize| if total == count { k } else { append_ops[k] };
        let key = |k: usize| operations.op_key(op_of(k));
        let record = |k: usize| (operations.op_key(op_of(k)), operations.op_value(op_of(k)).unwrap_or_default());
        let (recording, twigs, entries) = (&mut self.recording, &mut self.twigs[first_twig..=last_twig], &mut self.entries);
        let (((), ()), (pushed, ())) = rayon::join(
            || {
                rayon::join(
                    || appended.par_extend((0..total).into_par_iter().with_min_len(4096).map(|k| (*key(k), first_slot + k as u64))),
                    || {
                        if let Some(record) = recording.as_mut() {
                            record.appended_keys.par_extend((0..total).into_par_iter().with_min_len(4096).map(|k| *key(k)));
                        }
                    },
                )
            },
            || {
                rayon::join(
                    || entries.push_batch_parallel(total, &record),
                    || {
                        twigs.par_iter_mut().enumerate().for_each(|(offset, twig)| {
                            let twig_start = (first_twig + offset) * TWIG_SIZE;
                            let from = (first_slot as usize).max(twig_start);
                            let to = (first_slot as usize + total).min(twig_start + TWIG_SIZE);
                            for slot in from..to {
                                let local = slot - twig_start;
                                if let (Some(nodes), Some(leaf)) = (twig.nodes.as_deref_mut(), leaves[op_of(slot - first_slot as usize)]) {
                                    nodes[TWIG_SIZE + local] = leaf;
                                }
                                twig.bits[local / 8] |= 1 << (local % 8);
                            }
                        });
                    },
                )
            },
        );
        for twig_id in first_twig..=last_twig {
            mark_dirty(dirty, twig_id, DIRTY_LEAVES);
        }
        phases.writes_entries_us = at.elapsed().as_micros() as u64 - phases.writes_pairs_us;
        PARALLEL_APPLY_RUNS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Some(pushed)
    }

    #[cfg(not(feature = "rayon"))]
    fn parallel_apply_writes<O: LeafOps + ?Sized>(
        &mut self,
        _operations: &O,
        _leaves: &[Option<Hash>],
        _appended: &mut Vec<(Hash, u64)>,
        _dirty: &mut Vec<u8>,
        _phases: &mut ApplyPhases,
    ) -> Option<std::io::Result<()>> {
        None
    }

    /// The twig half of an append for the block apply: `slot`'s leaf and
    /// active bit, the twig's hashing left to [`rehash_dirty`]. The entry,
    /// the undo record, the cursor and the index are the caller's.
    fn set_twig_leaf(&mut self, slot: u64, leaf: Hash, dirty: &mut Vec<u8>) {
        let twig_id = (slot as usize) / TWIG_SIZE;
        let local = (slot as usize) % TWIG_SIZE;
        self.ensure_twig(twig_id);
        let twig = &mut self.twigs[twig_id];
        twig.nodes_mut()[TWIG_SIZE + local] = leaf;
        twig.bits[local / 8] |= 1 << (local % 8);
        mark_dirty(dirty, twig_id, DIRTY_LEAVES);
    }

    pub fn root(&self) -> Hash {
        if let Some(root) = self.ceiling_root() {
            return root;
        }
        if self.twigs.is_empty() {
            return NULL_HASH;
        }
        let cap = self.twigs.len().next_power_of_two();
        let mut upper = self.lock_upper();
        let root_of = |index: usize| self.twigs.get(index).map_or(NULL_HASH, |twig| twig.root);
        if upper.cap != cap {
            // The tree grew or shrank past a power of two: the shape changed.
            upper.rebuild(cap, self.twigs.len(), root_of);
        } else {
            // Every slot against the cached leaf level: O(cap), whatever changed.
            upper.refresh(0..cap, root_of);
        }
        upper.synced = true;
        let root = upper.nodes[1];
        debug_assert_eq!(root, self.root_full(), "the cached upper tree diverged from the full fold");
        root
    }

    /// The upper tree, rebuilt on the next read if a panic left it poisoned.
    fn lock_upper(&self) -> std::sync::MutexGuard<'_, UpperTree> {
        self.upper.lock().unwrap_or_else(|poisoned| {
            // A panic mid-refresh may have left the levels inconsistent: rebuild.
            let mut upper = poisoned.into_inner();
            upper.cap = 0;
            upper.synced = false;
            upper
        })
    }

    /// Marks the cached upper tree as possibly behind the twigs: the next
    /// block apply refreshes it by the full scan. Called by every mutation
    /// outside the block apply.
    fn upper_stale(&mut self) {
        match self.upper.get_mut() {
            Ok(upper) => upper.synced = false,
            Err(poisoned) => poisoned.into_inner().synced = false,
        }
    }

    /// The stand-in root under `N42_CEILING_SKIP_ROOT` once a block was
    /// applied with it ([`ceiling_skip_root`]): the base root at the base's
    /// cursor, a hash of the base root and the cursor past it.
    fn ceiling_root(&self) -> Option<Hash> {
        let (slot, root) = self.ceiling_base?;
        if !ceiling_skip_root() {
            return None;
        }
        Some(if self.next_slot == slot { root } else { ceiling_stand_in(&root, self.next_slot) })
    }

    /// The root after a block apply: with [`root_upper_dirty`] on and the
    /// upper tree in step with the twigs when the apply began (`synced`),
    /// only the twigs the block marked in `dirty` and those it opened past
    /// `old_twigs` are compared and their ancestors rehashed, O(dirty) where
    /// [`Self::root`] scans every slot. A small apply ([`small_apply_ops`])
    /// takes this path whatever the switch says: the scan grows with the
    /// state, a small block does not. A capacity change, or a cache not in
    /// step, takes [`Self::root`].
    fn root_after_apply(&self, synced: bool, old_twigs: usize, dirty: &[u8], small: bool) -> Hash {
        if self.twigs.is_empty() {
            return NULL_HASH;
        }
        let cap = self.twigs.len().next_power_of_two();
        let mut upper = self.lock_upper();
        if !synced || !(small || root_upper_dirty()) || upper.cap != cap || old_twigs > self.twigs.len() {
            drop(upper);
            return self.root();
        }
        let count = self.twigs.len();
        let marked = dirty.iter().take(old_twigs.min(count)).enumerate().filter(|(_, mark)| **mark != 0).map(|(i, _)| i);
        let ids = marked.chain(old_twigs..count);
        upper.refresh(ids, |index| self.twigs[index].root);
        upper.synced = true;
        let root = upper.nodes[1];
        debug_assert_eq!(root, self.root_full(), "the dirty-only upper refresh diverged from the full fold");
        root
    }

    /// The upper tree folded from zero: what [`Self::root`] computed on every
    /// call before the cache, kept to check the cache against.
    pub fn root_full(&self) -> Hash {
        if self.twigs.is_empty() {
            return NULL_HASH;
        }
        let cap = self.twigs.len().next_power_of_two();
        let mut upper = vec![NULL_HASH; cap * 2];
        for (index, twig) in self.twigs.iter().enumerate() {
            upper[cap + index] = twig.root;
        }
        for index in (1..cap).rev() {
            upper[index] = hash_node(&upper[index * 2], &upper[index * 2 + 1]);
        }
        upper[1]
    }

    /// The last block apply's retired slots, ascending and distinct, when
    /// that apply started from append cursor `base` and sorted them (the
    /// parallel retirement of a file store); else `None`.
    pub fn retired_sorted(&self, base: u64) -> Option<&[u64]> {
        let (from, sorted) = &self.retired_sorted;
        (*from == base && !sorted.is_empty()).then_some(sorted.as_slice())
    }

    /// The entry at `slot`, if the tree has one.
    ///
    /// This is what lets a caller record what a block changed without walking
    /// the whole leaf set: the slots a block appends are the contiguous range
    /// above the previous append cursor, and the slots it deactivates are named
    /// by its [`BlockUndo`]. Both are read one at a time through here, so the
    /// cost of persisting a block is the size of the block rather than the size
    /// of the state.
    pub fn entry_at(&self, slot: u64) -> Option<QmdbEntrySnapshot> {
        let slot = usize::try_from(slot).ok()?;
        if slot >= self.entries.len() {
            return None;
        }
        Some(self.entry_snapshot(slot))
    }

    /// `slot` as a snapshot entry: its payload, or (a compacted twig's dead
    /// slot) its leaf hash with a null key and an empty value.
    fn entry_snapshot(&self, slot: usize) -> QmdbEntrySnapshot {
        let entry = self.entries.entry(slot);
        match entry.content {
            SlotContent::Payload { key, value } => QmdbEntrySnapshot::new(key, value, entry.active),
            SlotContent::HashOnly { leaf_hash } => {
                QmdbEntrySnapshot { key: NULL_HASH, value: Vec::new(), active: entry.active, leaf_hash: Some(leaf_hash) }
            }
        }
    }

    pub fn snapshot(&self) -> QmdbSnapshot {
        QmdbSnapshot {
            next_slot: self.next_slot,
            entries: (0..self.entries.len()).map(|slot| self.entry_snapshot(slot)).collect(),
            dead_twigs: self
                .twigs
                .iter()
                .enumerate()
                .filter(|(_, twig)| twig.leaves_dropped)
                .map(|(id, twig)| (id as u64, twig.leaf_root))
                .collect(),
        }
    }

    pub fn from_snapshot(snapshot: &QmdbSnapshot) -> Result<Self, QmdbSnapshotError> {
        if snapshot.next_slot != snapshot.entries.len() as u64 {
            return Err(QmdbSnapshotError::NonPositional {
                entries: snapshot.entries.len(),
                next_slot: snapshot.next_slot,
            });
        }
        // Root-only twigs: full, every slot a dead hash-only placeholder.
        let dead_twigs: std::collections::BTreeMap<usize, Hash> =
            snapshot.dead_twigs.iter().map(|(twig, root)| (*twig as usize, *root)).collect();
        for twig in dead_twigs.keys() {
            let slots = snapshot.entries.get(twig * TWIG_SIZE..(twig + 1) * TWIG_SIZE);
            if !slots.is_some_and(|slots| slots.iter().all(|entry| entry.leaf_hash.is_some() && !entry.active)) {
                return Err(QmdbSnapshotError::InvalidDeadTwig { twig: *twig as u64 });
            }
        }
        let mut tree = Self::new();
        tree.next_slot = snapshot.next_slot;
        for (slot, entry) in snapshot.entries.iter().enumerate() {
            let twig_id = slot / TWIG_SIZE;
            let local = slot % TWIG_SIZE;
            tree.ensure_twig(twig_id);
            if dead_twigs.contains_key(&twig_id) {
                tree.entries.push_hash_only(NULL_HASH).expect("a heap push cannot fail");
                continue;
            }
            // A compacted twig's dead slot: the stored leaf hash, no payload.
            if let Some(leaf_hash) = entry.leaf_hash {
                if entry.active {
                    return Err(QmdbSnapshotError::ActiveHashOnly { slot: slot as u64 });
                }
                tree.twigs[twig_id].set_leaf_unchecked(local, leaf_hash);
                tree.entries.push_hash_only(leaf_hash).expect("a heap push cannot fail");
                continue;
            }
            tree.twigs[twig_id].set_leaf_unchecked(local, hash_leaf(&entry.key, &entry.value));
            // A fresh tree keeps its entries in the heap, where a push
            // cannot fail; `set_entry_file` moves them afterwards. The entry
            // goes in first: the index confirms keys against the store.
            tree.entries.push(entry.key, entry.value.clone()).expect("a heap push cannot fail");
            if entry.active {
                if tree
                    .index
                    .insert(entry.key, slot as u64, |s| tree.entries.key(s as usize))
                    .map_err(|e| QmdbSnapshotError::Index(e.to_string()))?
                    .is_some()
                {
                    return Err(QmdbSnapshotError::DuplicateActiveKey(entry.key));
                }
                tree.twigs[twig_id].bits[local / 8] |= 1 << (local % 8);
            } else {
                tree.entries.set_active(slot, false);
            }
        }
        for (twig, leaf_root) in dead_twigs {
            tree.twigs[twig] = Twig::root_only(leaf_root);
        }
        recompute_all(&mut tree.twigs);
        Ok(tree)
    }

    /// Import a gov5-style `SnapshotLog` only when every append slot is
    /// present. A sparse live-key export is insufficient: a dead entry's
    /// frozen leaf still contributes to the QMDB root. Rejecting it is safer
    /// than silently creating a root that cannot match replay-v2 checkpoints.
    pub fn from_slot_snapshot(snapshot: &QmdbSlotSnapshot) -> Result<Self, QmdbSnapshotError> {
        let mut entries = Vec::with_capacity(snapshot.entries.len());
        for (expected, entry) in snapshot.entries.iter().enumerate() {
            let expected = expected as u64;
            if entry.slot != expected {
                return Err(QmdbSnapshotError::NonContiguousSlotLog {
                    expected,
                    got: entry.slot,
                });
            }
            entries.push(QmdbEntrySnapshot::new(entry.key, entry.value.clone(), entry.active));
        }
        Self::from_snapshot(&QmdbSnapshot { next_slot: snapshot.next_slot, entries, dead_twigs: Vec::new() })
    }

    fn ensure_twig(&mut self, twig_id: usize) {
        // Called once per `set`, but the twig almost always exists already.
        // `null_level()` is 11 hash compressions, so computing it before the
        // guard burned them on every entry of a full import for nothing.
        if self.twigs.len() > twig_id {
            return;
        }
        let nulls = null_level();
        while self.twigs.len() <= twig_id {
            // A tree the prefault thread initialised and faulted in first,
            // then one this tree evicted, then a fresh allocation (a miss).
            if let Some(nodes) = crate::prefault::take_clean_twig_nodes() {
                self.twigs.push(Twig::with_nodes(nodes));
                continue;
            }
            let spare = self.spare_twig_nodes.pop();
            if spare.is_none() {
                TWIG_POOL_MISSES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
            self.twigs.push(Twig::new_in(&nulls, spare));
        }
    }

    fn deactivate(&mut self, slot: u64) {
        if !self.entries.is_active(slot as usize) {
            return;
        }
        self.entries.set_active(slot as usize, false);
        let twig_id = (slot as usize) / TWIG_SIZE;
        let local = (slot as usize) % TWIG_SIZE;
        self.twigs[twig_id].set_active(local, false);
        self.twigs[twig_id].last_retired_at = self.next_slot;
    }

    /// Drops the leaf nodes of every full twig whose slots all lie below
    /// `before` -- the oldest cursor any undo still held can rewind to --
    /// whether its slots are live or not. The world root needs only a twig's
    /// root and bits; reviving a slot rehashes only the bits; a proof, or a
    /// truncation cutting into the twig, rehashes its 2,048 entries from the
    /// entry store (`prove`, `apply_undo`). 128 KiB a twig, where
    /// `trim_dead_twigs` could drop only twigs without a live slot, of which
    /// a transfer chain's state has none. Starts where the last call stopped;
    /// returns how many twigs this call evicted.
    pub fn evict_twig_nodes(&mut self, before: u64) -> usize {
        let mut released = Vec::new();
        let evicted = self.evict_twig_nodes_into(before, &mut released);
        crate::prefault::recycle_twig_nodes(&mut released);
        evicted
    }

    /// [`Self::evict_twig_nodes`], keeping the evicted leaf trees for the
    /// twigs the tree opens next ([`TWIG_POOL_CAP`] of them) and handing the
    /// rest to `out` instead of freeing them here, so a caller under a lock
    /// frees them after letting it go: a persistence batch's worth of twigs
    /// is thousands of 128 KiB trees at once.
    pub fn evict_twig_nodes_into(&mut self, before: u64, out: &mut Vec<TwigNodes>) -> usize {
        let full = ((self.next_slot.min(before) as usize) / TWIG_SIZE).min(self.twigs.len());
        let mut evicted = 0;
        let shared = crate::prefault::shared_twig_pool();
        for twig in &mut self.twigs[self.evicted_below.min(full)..full] {
            if let Some(nodes) = twig.nodes.take() {
                // With the shared pool on, every evicted tree goes to the
                // caller, which hands it to the pool off its lock
                // (`prefault::recycle_twig_nodes`).
                if !shared && self.spare_twig_nodes.len() < TWIG_POOL_CAP {
                    self.spare_twig_nodes.push(nodes);
                } else {
                    out.push(nodes);
                }
                evicted += 1;
            }
        }
        self.evicted_below = self.evicted_below.max(full);
        evicted
    }

    /// Restores an evicted twig's leaf nodes from its entries, refusing --
    /// and leaving the twig as it was -- if they do not hash to its leaf root.
    fn hydrate(&mut self, twig_id: usize) -> Result<(), String> {
        if self.twigs[twig_id].nodes.is_some() {
            return Ok(());
        }
        let filled = (self.entries.len() - twig_id * TWIG_SIZE).min(TWIG_SIZE);
        let nodes = twig_leaf_nodes(&self.entries, twig_id, filled);
        // Under `N42_CEILING_SKIP_ROOT` no twig is rehashed, so a leaf root
        // is stale by design: nothing to check against.
        if nodes[1] != self.twigs[twig_id].leaf_root && self.ceiling_root().is_none() {
            return Err(format!("QMDB twig {twig_id}'s entries do not hash to its leaf root"));
        }
        self.twigs[twig_id].nodes = Some(nodes);
        self.evicted_below = self.evicted_below.min(twig_id);
        Ok(())
    }

    /// Drops the leaf nodes of every twig that no undo still held can touch
    /// and no proof can reach: every slot dead, every slot appended before
    /// `retired_before` (the retention window's oldest cursor, so no undo
    /// can truncate into it) and the last retirement before it too (so no
    /// undo can revive a slot in it). Only the twig's root and bits remain,
    /// which is all the world root needs. Returns how many were trimmed by
    /// this call.
    pub fn trim_dead_twigs(&mut self, retired_before: u64) -> usize {
        let mut trimmed = 0;
        for (twig_id, twig) in self.twigs.iter_mut().enumerate() {
            let last_slot = ((twig_id + 1) * TWIG_SIZE) as u64;
            if twig.nodes.is_none() || last_slot > retired_before || twig.last_retired_at >= retired_before {
                continue;
            }
            if !twig.is_dead() {
                continue;
            }
            twig.nodes = None;
            trimmed += 1;
        }
        trimmed
    }

    /// Rewrites up to `max_twigs` mostly dead twigs into `entries.relocated`
    /// (`docs/QMDB_COMPACTION_DESIGN.md` 3.4): each as one group in slot
    /// order -- a live slot's payload, a dead slot's leaf hash -- written to
    /// the file before its 2048 offsets are pointed at it, and made durable
    /// by the caller (`relocated_sync_handle`) or by `punch`. Slots, leaves,
    /// twig roots, active bits, proofs and the root are unchanged. Nothing is
    /// punched here: the report names the live keys' moves (for a read view)
    /// and the ranges left behind, which the caller punches
    /// ([`Self::punch`]) once no reader can name them.
    ///
    /// A candidate is a full twig whose every slot lies below `below_slot`
    /// and whose last retirement happened before it -- `below_slot` is the
    /// oldest cursor any undo record still held can rewind to, so no undo
    /// truncates into the twig or revives one of its slots -- with at least
    /// `min_dead_fraction` of its slots dead (a popcount of its active
    /// bits). A twig already relocated is a candidate again only if the
    /// slots that died since its last group are that fraction, at least one
    /// (the new group reads the old one's records). Candidates are taken
    /// oldest first. Each group's leaves are hashed from its own bytes and
    /// checked against the twig's leaf root before anything is written.
    ///
    /// A reopened tree does not know when its twigs last retired a slot (it
    /// reads as never), so after a restart `below_slot` must also be at or
    /// below the cursor of every undo record held across it.
    ///
    /// A heap tree has nothing to compact: the report is empty. No
    /// production caller in this stage; stage 3 schedules it on the
    /// pruner's thread with `below_slot` from the persisted head minus the
    /// retain depth.
    pub fn compact_twigs(
        &mut self,
        below_slot: u64,
        min_dead_fraction: f64,
        max_twigs: usize,
    ) -> Result<CompactReport, QmdbCompactError> {
        self.compact_twigs_from(below_slot, min_dead_fraction, max_twigs, 0, usize::MAX)
    }

    /// [`Self::compact_twigs`] looking at no more than `max_scan` twigs,
    /// starting at twig `from` and wrapping around to twig 0: the
    /// incremental scan of a scheduler that keeps the cursor
    /// (`CompactReport::next_twig`) between rounds, so a round under the
    /// forest's lock costs its budget and not the whole tree.
    pub fn compact_twigs_from(
        &mut self,
        below_slot: u64,
        min_dead_fraction: f64,
        max_twigs: usize,
        from: usize,
        max_scan: usize,
    ) -> Result<CompactReport, QmdbCompactError> {
        // Moved records leave the delta parts' offsets behind.
        self.fast_parts = None;
        let mut report = CompactReport::default();
        let Entries::File(file) = &mut self.entries else {
            return Ok(report);
        };
        let full = (below_slot.min(self.next_slot) as usize / TWIG_SIZE).min(self.twigs.len());
        let threshold = (min_dead_fraction.clamp(0.0, 1.0) * TWIG_SIZE as f64).ceil() as u32;
        let from = if from < full { from } else { 0 };
        report.next_twig = from;
        for twig_id in (from..full).chain(0..from).take(max_scan) {
            if report.twigs >= max_twigs {
                break;
            }
            report.next_twig = twig_id + 1;
            let twig = &self.twigs[twig_id];
            if twig.last_retired_at >= below_slot {
                continue;
            }
            let dead = file.dead_in_twig(twig_id);
            let eligible = match file.relocated_dead(twig_id) {
                // Stage 4: the last twigs of a mostly compacted offsets
                // segment go whatever their dead share, so the segment can be
                // released (`entry_store`'s per-twig starts).
                None => dead >= threshold || file.relocated_in_segment(twig_id) >= SEGMENT_MOP_UP_TWIGS,
                Some(before) => {
                    let since = dead.saturating_sub(before);
                    since > 0 && since >= threshold
                }
            };
            if !eligible {
                continue;
            }
            let expected = twig.nodes.as_ref().map_or(twig.leaf_root, |nodes| nodes[1]);
            let group = file.build_group(twig_id, |_| None).map_err(|e| QmdbCompactError::Store(e.to_string()))?;
            if twig_leaf_root(&group.leaves) != expected {
                return Err(QmdbCompactError::LeafRootMismatch { twig: twig_id });
            }
            let base = twig_id * TWIG_SIZE;
            let moved_from = report.moves.len();
            for slot in (base..base + TWIG_SIZE).filter(|slot| file.is_active(*slot)) {
                let (Some(key), Some(old)) = (file.key(slot), file.location(slot)) else {
                    return Err(QmdbCompactError::Store(format!("live slot {slot} has no payload")));
                };
                report.moves.push((*key, old, 0));
            }
            let done = file.append_group_durable(group, false).map_err(|e| QmdbCompactError::Store(e.to_string()))?;
            let live = (base..base + TWIG_SIZE).filter(|slot| file.is_active(*slot));
            for (entry, slot) in report.moves[moved_from..].iter_mut().zip(live) {
                entry.2 = file.location(slot).unwrap_or(u64::MAX);
            }
            report.twigs += 1;
            report.bytes_written += done.written;
            report.bytes_reclaimable += done.old.len();
            report.freed.push((twig_id, done.old));
        }
        Ok(report)
    }

    /// A handle on `entries.relocated` with every compacted group written to
    /// it, for the caller to `fsync` outside its lock (`compact_twigs` leaves
    /// that to it; `punch` syncs again before it frees anything). `None` in
    /// the heap or with nothing relocated.
    pub fn relocated_sync_handle(&mut self) -> std::io::Result<Option<std::fs::File>> {
        match &mut self.entries {
            Entries::File(file) => file.relocated_sync_handle(),
            Entries::Heap(_) => Ok(None),
        }
    }

    /// Punches `ranges` (a compaction's `freed`, `docs/QMDB_COMPACTION_DESIGN.md`
    /// 3.5): recorded in `entries.punched`, made durable, then freed on disk.
    /// The caller vouches that no reader can still name them (a read view's
    /// `moved_unreachable`); a clone of this tree taken before the
    /// compaction still names them and must not be read after. Nothing to do
    /// in the heap. Returns the bytes punched.
    pub fn punch(&mut self, ranges: &[(usize, crate::entry_store::FileRange)]) -> std::io::Result<u64> {
        match &mut self.entries {
            Entries::File(file) => file.punch(ranges),
            Entries::Heap(_) => Ok(0),
        }
    }

    /// Bytes of `entries.relocated` in complete groups (0 in the heap): what
    /// a file-mode checkpoint records (`ForestCheckpoint::relocated_len`).
    pub fn relocated_len(&self) -> u64 {
        self.entries.relocated_len()
    }

    /// Whether any slot keeps only its leaf hash (a compacted twig's dead
    /// slot): such a tree cannot be exported as a v1 portable snapshot. O(1)
    /// in the file; a scan of the entries in the heap.
    pub fn has_hash_only_slots(&self) -> bool {
        match &self.entries {
            Entries::File(file) => file.has_hash_only(),
            Entries::Heap(_) => (0..self.entries.len()).any(|slot| self.entries.is_hash_only(slot)),
        }
    }

    /// Every twig's root, in order (tests).
    #[cfg(test)]
    pub(crate) fn twig_roots(&self) -> Vec<Hash> {
        self.twigs.iter().map(|twig| twig.root).collect()
    }

    /// How many twigs hold only their root.
    pub fn trimmed_twigs(&self) -> usize {
        self.twigs.iter().filter(|twig| twig.nodes.is_none()).count()
    }

    /// How many twigs the tree has.
    pub fn twig_count(&self) -> usize {
        self.twigs.len()
    }
}

#[cfg(test)]
mod tests {
    /// Where a block's `apply_sorted_ops_recorded` goes on a tree the size
    /// of the bench's (3,000,000 entries; 133,000 updates and 14,000 new keys
    /// a block). `cargo test --release -p n42-twig-core --features rayon
    /// --lib where_apply_sorted_ops_goes -- --ignored --nocapture`.
    #[test]
    #[ignore = "timing"]
    fn where_apply_sorted_ops_goes() {
        use super::*;
        fn key(i: u64) -> Hash {
            let mut h = [0u8; 32];
            let x = (i.wrapping_mul(0x9e3779b97f4a7c15)).to_be_bytes();
            h[..8].copy_from_slice(&x);
            h[24..].copy_from_slice(&i.to_be_bytes());
            h
        }
        fn ops(keys: impl Iterator<Item = u64>, round: u8) -> Vec<QmdbOperation> {
            let mut ops: Vec<QmdbOperation> = keys.map(|i| QmdbOperation { key: key(i), value: Some(vec![round; 80]) }).collect();
            ops.sort_unstable_by_key(|o| o.key);
            ops
        }
        let mut tree = QmdbCompatTree::new();
        let mut next = 0u64;
        for _ in 0..20 {
            tree.apply_sorted_ops(ops(next..next + 150_000, 0)).unwrap();
            next += 150_000;
        }
        for round in 1..=4u8 {
            let mut block = ops((1_000..134_000).map(|i| i * 7 % 3_000_000), round);
            block.extend(ops(next..next + 14_000, round));
            block.sort_unstable_by_key(|o| o.key);
            next += 14_000;
            let at = std::time::Instant::now();
            let (_, undo, p) = tree.apply_sorted_ops_recorded_phased(block).unwrap();
            println!(
                "round {round}: {} ops in {} ms: sort {} leaves+lookups {} undo {} retire {} writes {} index {} rehash {} us; undo {} entries",
                p.ops,
                at.elapsed().as_millis(),
                p.sort_us,
                p.leaves_us,
                p.undo_us,
                p.retire_us,
                p.writes_us,
                p.index_us,
                p.rehash_us,
                undo.entries.len()
            );
        }
    }

    use super::*;

    /// The batched apply is `set`/`delete` in order: same root, same undo
    /// record, same snapshot, over blocks that create, update, delete and
    /// re-create keys across twig boundaries.
    #[test]
    fn batched_apply_matches_one_operation_at_a_time() {
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let key_of = |n: u64| {
            let mut key = [0u8; 32];
            key[..8].copy_from_slice(&n.to_le_bytes());
            key
        };
        let mut batched = QmdbCompatTree::new();
        let mut one_by_one = QmdbCompatTree::new();
        for block in 0..6 {
            let count = if block == 0 { 1_800 } else { 900 };
            let mut seen = std::collections::HashSet::new();
            let mut operations = Vec::new();
            while operations.len() < count {
                let r = next();
                let key = key_of(r % 2_500);
                if !seen.insert(key) {
                    continue;
                }
                let value = if r % 7 == 0 && block > 0 {
                    None
                } else {
                    Some((0..(8 + (r % 40) as usize)).map(|i| (r as u8).wrapping_add(i as u8)).collect())
                };
                operations.push(QmdbOperation { key, value });
            }
            let mut ordered = operations.clone();
            ordered.sort_unstable_by_key(|operation| operation.key);
            one_by_one.start_undo_recording();
            for operation in ordered {
                match operation.value {
                    Some(value) => one_by_one.set(operation.key, value).unwrap(),
                    None => {
                        one_by_one.delete(&operation.key);
                    }
                }
            }
            let expected_root = one_by_one.root();
            let expected_undo = one_by_one.stop_undo_recording().unwrap();
            let (root, undo) = batched.apply_sorted_ops_recorded(operations).unwrap();
            assert_eq!(root, expected_root, "root differs at block {block}");
            assert_eq!(undo, expected_undo, "undo record differs at block {block}");
            assert_eq!(batched.snapshot(), one_by_one.snapshot(), "snapshot differs at block {block}");
        }
    }

    /// A small apply -- on the calling thread, each twig rehashed only above
    /// the leaves it took, the upper tree refreshed from the dirty twigs --
    /// leaves the tree, the undo record and the root the pooled apply
    /// leaves: blocks of 1 to 48 operations, and of 200, that create, update
    /// and delete keys across several twigs, a block over the bound now and
    /// then (the pooled path on both), and reverts, on the heap and in an
    /// entry file.
    #[test]
    fn a_small_apply_equals_the_pooled_one() {
        for in_file in [false, true] {
            let dir = std::env::temp_dir().join(format!("n42-twig-small-apply-{}-{in_file}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let mut seed = 0x9e37_79b9_7f4a_7c15u64;
            let mut next = || {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                seed
            };
            let key_of = |n: u64| {
                let mut key = [0u8; 32];
                key[..8].copy_from_slice(&n.wrapping_mul(0x9e37_79b9_7f4a_7c15).to_be_bytes());
                key[24..].copy_from_slice(&n.to_be_bytes());
                key
            };
            let mut pooled = QmdbCompatTree::new();
            let mut small = QmdbCompatTree::new();
            if in_file {
                pooled.set_entry_file(&dir.join("pooled.log")).unwrap();
                small.set_entry_file(&dir.join("small.log")).unwrap();
            }
            let both = |pooled: &mut QmdbCompatTree, small: &mut QmdbCompatTree, ops: &QmdbOps, at: &str| {
                set_small_apply_ops(Some(0));
                let (pooled_root, pooled_undo, _) = pooled.apply_ops_recorded_phased(ops).unwrap();
                set_small_apply_ops(Some(SMALL_APPLY_OPS));
                let (small_root, small_undo, _) = small.apply_ops_recorded_phased(ops).unwrap();
                set_small_apply_ops(None);
                assert_eq!(small_root, pooled_root, "root differs {at} (file {in_file})");
                assert_eq!(small_root, small.root_full(), "the cached upper tree differs from the full fold {at}");
                assert_eq!(small_undo, pooled_undo, "undo record differs {at} (file {in_file})");
                assert_eq!(small.next_slot(), pooled.next_slot(), "cursor differs {at}");
                (pooled_undo, small_undo)
            };
            for block in 0..700u64 {
                let count = match block {
                    b if b % 97 == 96 => 300,
                    b if b % 31 == 30 => 200,
                    _ => 1 + (next() % 48) as usize,
                };
                let mut seen = std::collections::HashSet::new();
                let mut operations = Vec::new();
                while operations.len() < count {
                    let r = next();
                    // Two thirds of the keys from a small live set (updates
                    // and deletions), the rest new.
                    let key = if r % 3 == 0 { key_of(1_000_000 + block * 1000 + operations.len() as u64) } else { key_of(r % 3_000) };
                    if !seen.insert(key) {
                        continue;
                    }
                    let value = if r % 7 == 0 && block > 0 { None } else { Some((0..(4 + (r % 60) as usize)).map(|i| (r as u8).wrapping_add(i as u8)).collect()) };
                    operations.push(QmdbOperation { key, value });
                }
                let mut ops = QmdbOps::from(operations);
                ops.sort();
                let at = format!("at block {block}");
                let (pooled_undo, small_undo) = both(&mut pooled, &mut small, &ops, &at);
                // Every seventh block is reverted on both and applied again,
                // so appends land over abandoned slots and truncated twigs.
                if block % 7 == 6 {
                    pooled.apply_undo(&pooled_undo).unwrap();
                    small.apply_undo(&small_undo).unwrap();
                    assert_eq!(small.root(), pooled.root(), "root after the revert {at}");
                    both(&mut pooled, &mut small, &ops, &format!("{at}, applied again"));
                }
                if block % 100 == 99 {
                    assert_eq!(small.snapshot(), pooled.snapshot(), "snapshot differs {at} (file {in_file})");
                }
            }
            assert!(small.next_slot() > 3 * TWIG_SIZE as u64, "the blocks crossed several twigs");
            assert_eq!(small.snapshot(), pooled.snapshot(), "final snapshot differs (file {in_file})");
            // A tree rebuilt from the snapshot (every twig recomputed whole) has the same root.
            if !in_file {
                assert_eq!(QmdbCompatTree::from_snapshot(&small.snapshot()).unwrap().root(), small.root());
            }
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// `N42_QMDB_PARALLEL_APPLY`: the parallel apply -- with the leaf hashes
    /// computed by the apply or handed in ahead ([`LeafHashes`]) -- leaves
    /// the root, the undo record, the cursor, the snapshot and the entry
    /// file the serial apply leaves, in memory and in a file whose chunks
    /// (1 MiB in the unit tests) are sealed inside blocks, over blocks that
    /// create, update, delete and re-create keys across many twigs, and
    /// after reverts. Hashes that belong to other operations are ignored.
    #[test]
    fn parallel_apply_equals_the_serial_one() {
        for in_file in [false, true] {
            for ahead in [false, true] {
                let dir = std::env::temp_dir().join(format!("n42-twig-parallel-apply-{}-{in_file}-{ahead}", std::process::id()));
                let _ = std::fs::remove_dir_all(&dir);
                std::fs::create_dir_all(&dir).unwrap();
                let mut seed = 0x2545_f491_4f6c_dd1du64;
                let mut next = || {
                    seed ^= seed << 13;
                    seed ^= seed >> 7;
                    seed ^= seed << 17;
                    seed
                };
                let key_of = |n: u64| {
                    let mut key = [0u8; 32];
                    key[..8].copy_from_slice(&n.wrapping_mul(0x9e37_79b9_7f4a_7c15).to_be_bytes());
                    key[24..].copy_from_slice(&n.to_be_bytes());
                    key
                };
                let mut serial = QmdbCompatTree::new();
                let mut parallel = QmdbCompatTree::new();
                if in_file {
                    serial.set_entry_file(&dir.join("serial.log")).unwrap();
                    parallel.set_entry_file(&dir.join("parallel.log")).unwrap();
                }
                let runs_before = parallel_apply_runs();
                let mut undos = Vec::new();
                for block in 0..14u64 {
                    let count = if block == 0 { 12_000 } else { 7_000 };
                    let mut seen = std::collections::HashSet::new();
                    let mut operations = Vec::new();
                    while operations.len() < count {
                        let r = next();
                        let key = key_of(r % 20_000);
                        if !seen.insert(key) {
                            continue;
                        }
                        let value = if r % 9 == 0 && block > 0 {
                            None
                        } else {
                            Some((0..(4 + (r % 90) as usize)).map(|i| (r as u8).wrapping_add(i as u8)).collect())
                        };
                        operations.push(QmdbOperation { key, value });
                    }
                    let mut ops = QmdbOps::from(operations);
                    ops.sort();
                    set_parallel_apply_on_this_thread(Some(false));
                    let (serial_root, serial_undo, _) = serial.apply_ops_recorded_phased(&ops).unwrap();
                    set_parallel_apply_on_this_thread(Some(true));
                    let leaves = ahead.then(|| LeafHashes::of(&ops));
                    let (parallel_root, parallel_undo, _) = parallel.apply_ops_recorded_phased_with(&ops, leaves.as_ref()).unwrap();
                    set_parallel_apply_on_this_thread(None);
                    assert_eq!(parallel_root, serial_root, "root differs at block {block} (file {in_file}, ahead {ahead})");
                    assert_eq!(parallel_undo, serial_undo, "undo record differs at block {block} (file {in_file}, ahead {ahead})");
                    assert_eq!(parallel.next_slot(), serial.next_slot(), "cursor differs at block {block}");
                    assert_eq!(parallel.snapshot(), serial.snapshot(), "snapshot differs at block {block} (file {in_file})");
                    // A file store's parallel retirement keeps its slots
                    // sorted for the forest's delta: the undo's, sorted.
                    #[cfg(feature = "rayon")]
                    if in_file && parallel_undo.retired_len() > 0 {
                        let mut expected: Vec<u64> = parallel_undo.retired_slots().collect();
                        expected.sort_unstable();
                        expected.dedup();
                        assert_eq!(parallel.retired_sorted(parallel_undo.prev_next_slot), Some(expected.as_slice()), "sorted retirements at block {block}");
                        assert_eq!(parallel.retired_sorted(parallel_undo.prev_next_slot + 1), None);
                    }
                    // Every fifth block is reverted on both and applied again
                    // in parallel, so appends land over abandoned slots.
                    if block % 5 == 4 {
                        serial.apply_undo(&serial_undo).unwrap();
                        parallel.apply_undo(&parallel_undo).unwrap();
                        assert_eq!(parallel.root(), serial.root(), "root after the revert at block {block}");
                        set_parallel_apply_on_this_thread(Some(false));
                        let (serial_root, serial_undo, _) = serial.apply_ops_recorded_phased(&ops).unwrap();
                        set_parallel_apply_on_this_thread(Some(true));
                        let (parallel_root, parallel_undo, _) = parallel.apply_ops_recorded_phased_with(&ops, leaves.as_ref()).unwrap();
                        set_parallel_apply_on_this_thread(None);
                        assert_eq!(parallel_root, serial_root, "root differs re-applying block {block}");
                        assert_eq!(parallel_undo, serial_undo, "undo differs re-applying block {block}");
                        undos.push(parallel_undo);
                    }
                }
                #[cfg(feature = "rayon")]
                assert!(parallel_apply_runs() >= runs_before + 14, "the parallel apply ran");
                let _ = runs_before;
                // Hashes of other operations are ignored, not trusted.
                let mut other = QmdbOps::from(vec![QmdbOperation { key: key_of(1), value: Some(vec![1, 2, 3]) }, QmdbOperation { key: key_of(2), value: Some(vec![4]) }]);
                other.sort();
                let mut mine = QmdbOps::from(vec![QmdbOperation { key: key_of(1), value: Some(vec![9, 9]) }, QmdbOperation { key: key_of(2), value: Some(vec![8]) }]);
                mine.sort();
                let wrong = LeafHashes::of(&other);
                set_parallel_apply_on_this_thread(Some(false));
                let (serial_root, _, _) = serial.apply_ops_recorded_phased(&mine).unwrap();
                set_parallel_apply_on_this_thread(Some(true));
                let (parallel_root, _, _) = parallel.apply_ops_recorded_phased_with(&mine, Some(&wrong)).unwrap();
                set_parallel_apply_on_this_thread(None);
                assert_eq!(parallel_root, serial_root, "foreign leaf hashes were used");
                if in_file {
                    serial.sync_entries().unwrap();
                    parallel.sync_entries().unwrap();
                    let serial_bytes = std::fs::read(dir.join("serial.log")).unwrap();
                    let parallel_bytes = std::fs::read(dir.join("parallel.log")).unwrap();
                    assert!(serial_bytes.len() > 3 << 20, "the blocks crossed several chunk seals");
                    assert_eq!(serial_bytes, parallel_bytes, "the entry files differ");
                }
                let _ = std::fs::remove_dir_all(&dir);
            }
        }
    }

    #[test]
    fn precomputed_leaves_reject_an_unprobed_interior_change() {
        let make = |changed: bool| {
            let mut ops = QmdbOps::new();
            for i in 0..7u8 {
                ops.push([i; 32], Some(&[if changed && i == 1 { 99 } else { i }]));
            }
            ops.sort();
            ops
        };
        let original = make(false);
        let leaves = LeafHashes::of(&original);
        assert!(leaves.belongs_to(&original.clone()), "an unchanged clone keeps its identity");
        let moved = original;
        assert!(leaves.belongs_to(&moved), "moves preserve the cache");
        let mut changed_clone = moved.clone();
        changed_clone.push([9; 32], Some(&[9]));
        assert!(!leaves.belongs_to(&changed_clone));
        let mut resorted = moved.clone();
        resorted.sort();
        assert!(!leaves.belongs_to(&resorted));
        let merged = moved.clone().merge_sorted(make(true), &[]);
        assert!(!leaves.belongs_to(&merged));
        let concatenated = QmdbOps::concat(vec![moved.clone()]);
        assert!(!leaves.belongs_to(&concatenated));
        let mut rewritten = moved.clone();
        rewritten.push_with([8; 32], |values| values[1] = 99);
        assert!(!leaves.belongs_to(&rewritten));
        assert!(leaves.belongs_to(&moved), "mutating clones leaves the source intact");
        let changed = make(true);
        let mut expected = QmdbCompatTree::new();
        let mut actual = QmdbCompatTree::new();
        let (root, _, _) = expected.apply_ops_recorded_phased(&changed).unwrap();
        let (got, _, _) = actual.apply_ops_recorded_phased_with(&changed, Some(&leaves)).unwrap();
        assert_eq!(got, root, "foreign hashes must never change the state root");
        assert_eq!(actual.snapshot(), expected.snapshot());
    }

    /// `N42_QMDB_PARALLEL_WRITES`: the parallel structural writes leave the
    /// tree, the undo record, the snapshot and the entries the serial writes
    /// leave, in memory and in the entry file, over blocks that create,
    /// update, delete and re-create keys across many twigs (a 5,000-key
    /// block spans three). Without the `rayon` feature both trees write
    /// serially.
    #[test]
    fn parallel_writes_equal_the_serial_ones() {
        // The parallel apply, when the environment turns it on, takes the
        // writes over; this test is about the older switch.
        set_parallel_apply_on_this_thread(Some(false));
        for in_file in [false, true] {
            let dir = std::env::temp_dir().join(format!("n42-twig-parallel-writes-{}-{in_file}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let mut seed = 0x9e37_79b9_7f4a_7c15u64;
            let mut next = || {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                seed
            };
            let key_of = |n: u64| {
                let mut key = [0u8; 32];
                key[..8].copy_from_slice(&n.wrapping_mul(0x2545_f491_4f6c_dd1d).to_be_bytes());
                key[24..].copy_from_slice(&n.to_be_bytes());
                key
            };
            let mut serial = QmdbCompatTree::new();
            let mut parallel = QmdbCompatTree::new();
            if in_file {
                serial.set_entry_file(&dir.join("serial.log")).unwrap();
                parallel.set_entry_file(&dir.join("parallel.log")).unwrap();
            }
            for block in 0..8u64 {
                let count = if block == 0 { 9_000 } else { 5_000 };
                let mut seen = std::collections::HashSet::new();
                let mut operations = Vec::new();
                while operations.len() < count {
                    let r = next();
                    let key = key_of(r % 12_000);
                    if !seen.insert(key) {
                        continue;
                    }
                    let value = if r % 9 == 0 && block > 0 {
                        None
                    } else {
                        Some((0..(4 + (r % 40) as usize)).map(|i| (r as u8).wrapping_add(i as u8)).collect())
                    };
                    operations.push(QmdbOperation { key, value });
                }
                set_parallel_writes_on_this_thread(Some(false));
                let (serial_root, serial_undo) = serial.apply_sorted_ops_recorded(operations.clone()).unwrap();
                set_parallel_writes_on_this_thread(Some(true));
                let (parallel_root, parallel_undo) = parallel.apply_sorted_ops_recorded(operations).unwrap();
                set_parallel_writes_on_this_thread(None);
                assert_eq!(parallel_root, serial_root, "root differs at block {block} (file {in_file})");
                assert_eq!(parallel_undo, serial_undo, "undo record differs at block {block} (file {in_file})");
                assert_eq!(parallel.next_slot(), serial.next_slot(), "cursor differs at block {block}");
                assert_eq!(parallel.snapshot(), serial.snapshot(), "snapshot differs at block {block} (file {in_file})");
            }
            #[cfg(feature = "rayon")]
            assert!(parallel_writes_runs() >= 8, "the parallel writes ran");
            if in_file {
                let serial_bytes = std::fs::read(dir.join("serial.log")).unwrap();
                let parallel_bytes = std::fs::read(dir.join("parallel.log")).unwrap();
                assert_eq!(serial_bytes, parallel_bytes, "the entry files differ");
            }
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[derive(serde::Deserialize)]
    struct CrossClientVector {
        version: String,
        workload: CrossClientWorkload,
        checkpoints: CrossClientCheckpoints,
        proof: CrossClientProof,
        portable: CrossClientPortable,
    }

    #[derive(serde::Deserialize)]
    struct CrossClientWorkload {
        insert_count: u64,
        updates: Vec<[u64; 2]>,
        deletes: Vec<u64>,
    }

    #[derive(serde::Deserialize)]
    struct CrossClientCheckpoints {
        insert_root: String,
        update_root: String,
        delete_root: String,
        next_slot: u64,
        live_count: usize,
        snapshot_entries: usize,
    }

    #[derive(serde::Deserialize)]
    struct CrossClientProof {
        key: u64,
        hex: String,
    }

    #[derive(serde::Deserialize)]
    struct CrossClientPortable {
        hex: String,
    }

    fn key(byte: u8) -> Hash {
        [byte; 32]
    }

    fn interop_key(value: u64) -> Hash {
        let mut key = [0_u8; 32];
        key[..8].copy_from_slice(&value.to_le_bytes());
        key
    }

    fn interop_value(value: u64) -> Vec<u8> {
        value.to_le_bytes().to_vec()
    }

    #[test]
    fn gov5_state_leaf_codec_matches_marshal_v2_layout() {
        let zero = [0_u8; 32];
        assert_eq!(encode_gov5_account_value(0, &zero, &zero), [0]);
        assert_eq!(
            encode_gov5_account_value(100_000, &zero, &GOV5_EMPTY_CODE_HASH),
            hex::decode("01a08d06").unwrap()
        );

        let mut one_eth = [0_u8; 32];
        one_eth[24..].copy_from_slice(&1_000_000_000_000_000_000_u64.to_be_bytes());
        assert_eq!(
            encode_gov5_account_value(0, &one_eth, &zero),
            hex::decode("02080de0b6b3a7640000").unwrap()
        );

        let code_hash = [0x12; 32];
        let mut balance = [0_u8; 32];
        balance[24..].copy_from_slice(&5_000_000_000_000_000_000_u64.to_be_bytes());
        let encoded = encode_gov5_account_value(42, &balance, &code_hash);
        assert_eq!(encoded[0], 0x0b);
        assert_eq!(
            &encoded[1..11],
            &hex::decode("2a084563918244f40000").unwrap()
        );
        assert_eq!(&encoded[11..], &code_hash);
    }

    #[test]
    fn gov5_account_values_decode_strictly() {
        let mut balance = [0_u8; 32];
        balance[24..].copy_from_slice(&5_000_000_000_000_000_000_u64.to_be_bytes());
        for (nonce, balance, code) in [(0, [0; 32], None), (42, balance, Some([0x12; 32])), (u64::MAX, balance, None)] {
            let encoded = encode_gov5_account_value(nonce, &balance, &code.unwrap_or(NULL_HASH));
            assert_eq!(
                decode_gov5_account_value(&encoded),
                Some(Gov5AccountValue { nonce, balance, code_hash: code }),
                "{encoded:02x?}"
            );
            let mut trailing = encoded.clone();
            trailing.push(0);
            assert_eq!(decode_gov5_account_value(&trailing), None);
        }
        // An unknown presence bit, a non-minimal balance, a truncated nonce,
        // the empty code hash written out, nothing at all.
        assert_eq!(decode_gov5_account_value(&[0x10]), None);
        assert_eq!(decode_gov5_account_value(&hex::decode("0202000a").unwrap()), None);
        assert_eq!(decode_gov5_account_value(&[0x01, 0x80]), None);
        let mut empty_code = vec![0x08];
        empty_code.extend_from_slice(&GOV5_EMPTY_CODE_HASH);
        assert_eq!(decode_gov5_account_value(&empty_code), None);
        assert_eq!(decode_gov5_account_value(&[]), None);
    }

    #[test]
    fn gov5_keys_and_sorted_block_mutations_are_deterministic() {
        let address = [0x11; 20];
        let slot = [0x22; 32];
        assert_eq!(
            gov5_account_key(&address),
            *blake3::hash(&address).as_bytes()
        );
        let mut storage_input = [0_u8; 52];
        storage_input[..20].copy_from_slice(&address);
        storage_input[20..].copy_from_slice(&slot);
        assert_eq!(
            gov5_storage_key(&address, &slot),
            *blake3::hash(&storage_input).as_bytes()
        );

        let operations = vec![
            QmdbOperation {
                key: key(3),
                value: Some(b"three".to_vec()),
            },
            QmdbOperation {
                key: key(1),
                value: Some(b"one".to_vec()),
            },
            QmdbOperation {
                key: key(2),
                value: Some(b"two".to_vec()),
            },
        ];
        let mut sorted = QmdbCompatTree::new();
        let sorted_root = sorted.apply_sorted_ops(operations).unwrap();
        let mut expected = QmdbCompatTree::new();
        expected.set(key(1), b"one".to_vec()).unwrap();
        expected.set(key(2), b"two".to_vec()).unwrap();
        expected.set(key(3), b"three".to_vec()).unwrap();
        assert_eq!(sorted_root, expected.root());

        let before = sorted.snapshot();
        let duplicate = sorted.apply_sorted_ops([
            QmdbOperation {
                key: key(4),
                value: Some(b"first".to_vec()),
            },
            QmdbOperation {
                key: key(4),
                value: None,
            },
        ]);
        assert_eq!(duplicate, Err(QmdbOperationError::DuplicateKey(key(4))));
        assert_eq!(sorted.snapshot(), before);
    }

    #[test]
    fn matches_gov5_cross_client_v1_vectors() {
        let vector: CrossClientVector =
            serde_json::from_str(include_str!("../testdata/cross_client_v1.json")).unwrap();
        assert_eq!(vector.version, "n42-qmdb-interop-v1");

        let mut tree = QmdbCompatTree::new();
        for value in 0..vector.workload.insert_count {
            tree.set(interop_key(value), interop_value(value)).unwrap();
        }
        assert_eq!(hex::encode(tree.root()), vector.checkpoints.insert_root);

        for [key, value] in vector.workload.updates {
            tree.set(interop_key(key), interop_value(value)).unwrap();
        }
        assert_eq!(hex::encode(tree.root()), vector.checkpoints.update_root);

        for key in vector.workload.deletes {
            assert!(tree.delete(&interop_key(key)));
        }
        let final_root = tree.root();
        assert_eq!(hex::encode(final_root), vector.checkpoints.delete_root);
        assert_eq!(tree.next_slot(), vector.checkpoints.next_slot);
        assert_eq!(tree.len(), vector.checkpoints.live_count);

        let snapshot = tree.snapshot();
        assert_eq!(snapshot.entries.len(), vector.checkpoints.snapshot_entries);
        let slots = QmdbSlotSnapshot {
            next_slot: snapshot.next_slot,
            entries: snapshot
                .entries
                .iter()
                .enumerate()
                .map(|(slot, entry)| QmdbSlotEntry {
                    slot: slot as u64,
                    key: entry.key,
                    value: entry.value.clone(),
                    active: entry.active,
                })
                .collect(),
        };
        assert_eq!(
            QmdbCompatTree::from_slot_snapshot(&slots).unwrap().root(),
            final_root
        );

        let proof_bytes = hex::decode(vector.proof.hex).unwrap();
        let proof = QmdbProof::decode(&proof_bytes).unwrap();
        assert_eq!(proof.key, interop_key(vector.proof.key));
        assert!(proof.verify_for_key(&final_root, &interop_key(vector.proof.key)));

        let portable_bytes = hex::decode(vector.portable.hex).unwrap();
        let portable = QmdbPortableSnapshot::decode(&portable_bytes).unwrap();
        assert_eq!(portable.chain_id, 1143);
        assert_eq!(portable.genesis_hash, interop_key(0x11));
        assert_eq!(portable.block_number, 42);
        assert_eq!(portable.block_hash, interop_key(0x22));
        assert_eq!(portable.slots.next_slot, 3);
        assert_eq!(
            portable
                .verify_and_build(1143, &interop_key(0x11))
                .unwrap()
                .root(),
            portable.root
        );
    }

    #[test]
    fn portable_snapshot_roundtrip_checks_identity_root_and_digest() {
        let mut tree = QmdbCompatTree::new();
        for value in 0..2050 {
            tree.set(interop_key(value), interop_value(value)).unwrap();
        }
        tree.set(interop_key(7), interop_value(1_000_007)).unwrap();
        assert!(tree.delete(&interop_key(9)));
        let snapshot = tree.snapshot();
        let genesis_hash = interop_key(0x11);
        let portable = QmdbPortableSnapshot {
            chain_id: 1143,
            genesis_hash,
            block_number: 42,
            block_hash: interop_key(0x22),
            root: tree.root(),
            slots: QmdbSlotSnapshot {
                next_slot: snapshot.next_slot,
                entries: snapshot
                    .entries
                    .iter()
                    .enumerate()
                    .map(|(slot, entry)| QmdbSlotEntry {
                        slot: slot as u64,
                        key: entry.key,
                        value: entry.value.clone(),
                        active: entry.active,
                    })
                    .collect(),
            },
        };
        let encoded = portable.encode().unwrap();
        let decoded = QmdbPortableSnapshot::decode(&encoded).unwrap();
        assert_eq!(decoded, portable);
        assert_eq!(
            decoded
                .verify_and_build(1143, &genesis_hash)
                .unwrap()
                .root(),
            portable.root
        );
        assert!(matches!(
            decoded.verify_and_build(1, &genesis_hash),
            Err(QmdbPortableError::WrongChainId {
                expected: 1,
                got: 1143
            })
        ));

        let mut wrong_root = decoded.clone();
        wrong_root.root[0] ^= 0x80;
        let wrong_root = QmdbPortableSnapshot::decode(&wrong_root.encode().unwrap()).unwrap();
        assert!(matches!(
            wrong_root.verify_and_build(1143, &genesis_hash),
            Err(QmdbPortableError::RootMismatch)
        ));

        let mut tampered = encoded;
        tampered[PORTABLE_SNAPSHOT_HEADER_SIZE] ^= 0x80;
        assert!(matches!(
            QmdbPortableSnapshot::decode(&tampered),
            Err(QmdbPortableError::ContentHashMismatch)
        ));
    }

    /// Builds a positional portable snapshot from `n` sequential inserts so the
    /// streaming verifier can be exercised against the same pinned root as the
    /// in-memory path.
    fn build_sequential_portable(chain_id: u64, genesis: Hash, n: u64) -> QmdbPortableSnapshot {
        let mut tree = QmdbCompatTree::new();
        for value in 0..n {
            tree.set(interop_key(value), interop_value(value)).unwrap();
        }
        let snapshot = tree.snapshot();
        QmdbPortableSnapshot {
            chain_id,
            genesis_hash: genesis,
            block_number: 7,
            block_hash: interop_key(0x99),
            root: tree.root(),
            slots: QmdbSlotSnapshot {
                next_slot: snapshot.next_slot,
                entries: snapshot
                    .entries
                    .iter()
                    .enumerate()
                    .map(|(slot, entry)| QmdbSlotEntry {
                        slot: slot as u64,
                        key: entry.key,
                        value: entry.value.clone(),
                        active: entry.active,
                    })
                    .collect(),
            },
        }
    }

    // HIGH-2 regression: the streaming full-replay verifier (`verify_portable_stream`,
    // the path that actually runs the 87.8M-slot replay) was previously exercised
    // only by the example binary. Pin it to the same root as the in-memory path.
    #[test]
    fn verify_portable_stream_matches_in_memory_root() {
        let genesis = interop_key(0x11);
        let portable = build_sequential_portable(1143, genesis, 2050);
        let in_memory_root = portable.verify_and_build(1143, &genesis).unwrap().root();
        let encoded = portable.encode().unwrap();

        let streamed = verify_portable_stream(encoded.as_slice(), 1143, &genesis).unwrap();
        assert_eq!(
            streamed.root, portable.root,
            "streaming root must match snapshot claim"
        );
        assert_eq!(
            streamed.root, in_memory_root,
            "streaming path must agree with in-memory path"
        );
        assert_eq!(streamed.next_slot, 2050);
        assert_eq!(streamed.live_count, 2050);

        // Wrong chain identity is rejected before any root work.
        assert!(matches!(
            verify_portable_stream(encoded.as_slice(), 1, &genesis),
            Err(QmdbPortableError::WrongChainId {
                expected: 1,
                got: 1143
            })
        ));
    }

    // MEDIUM-3 regression: a non-power-of-two twig count exercises the padding
    // fold (`next_power_of_two`) that all prior fixtures (exactly 2 twigs) skipped.
    // 5000 entries = 3 twigs (2048 + 2048 + 904). Streaming and in-memory folds
    // must agree, so an accidental divergence in either fold is caught.
    #[test]
    fn verify_portable_stream_non_power_of_two_twig_count() {
        let genesis = interop_key(0x11);
        let portable = build_sequential_portable(1143, genesis, 5000);
        let in_memory_root = portable.verify_and_build(1143, &genesis).unwrap().root();
        let encoded = portable.encode().unwrap();

        let streamed = verify_portable_stream(encoded.as_slice(), 1143, &genesis).unwrap();
        assert_eq!(
            streamed.root, in_memory_root,
            "3-twig fold must agree across paths"
        );
        assert_eq!(streamed.next_slot, 5000);
    }

    // HIGH-1 regression: an oversized `next_slot` header field must not drive a
    // pre-authentication multi-GB allocation. With the `Vec::new()` fix the
    // verifier reads on demand and fails fast on the truncated body instead of
    // reserving `next_slot / TWIG_SIZE` hashes up front.
    #[test]
    fn oversized_next_slot_header_does_not_preallocate() {
        let huge: u64 = 1 << 40; // ~5.4e8 twigs => ~17GB if reserved up front
        let mut header = Vec::new();
        header.extend_from_slice(PORTABLE_SNAPSHOT_MAGIC);
        header.extend_from_slice(&1143u64.to_le_bytes()); // chain_id
        header.extend_from_slice(&interop_key(0x11)); // genesis
        header.extend_from_slice(&7u64.to_le_bytes()); // block_number
        header.extend_from_slice(&interop_key(0x99)); // block_hash
        header.extend_from_slice(&[0u8; 32]); // claimed_root
        header.extend_from_slice(&huge.to_le_bytes()); // next_slot
        header.extend_from_slice(&huge.to_le_bytes()); // entry_count == next_slot
        // No entries / no valid digest: the stream must error on the first missing
        // entry read, never having reserved for `huge` twigs.
        let result = verify_portable_stream(header.as_slice(), 1143, &interop_key(0x11));
        assert!(
            result.is_err(),
            "truncated oversized stream must fail, not OOM"
        );
    }

    /// A refused entry-file write on the one-at-a-time path is an error, not
    /// a panic.
    #[cfg(feature = "failpoints")]
    #[test]
    fn a_refused_write_in_set_is_an_error() {
        let dir = std::env::temp_dir().join(format!("n42-twig-set-refused-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("entries.log");
        let mut tree = QmdbCompatTree::new();
        tree.set(key(1), b"one".to_vec()).unwrap();
        tree.set_entry_file(&path).unwrap();
        crate::entry_store::failpoints::fail_next_append(&path, 0);
        let err = tree.set(key(2), b"two".to_vec()).unwrap_err();
        assert!(matches!(err, QmdbOperationError::Store(_)), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A clone of a file-backed tree reads as the original stood but refuses
    /// every append and cut, and carries no truncation guard; the original
    /// goes on unaffected.
    #[test]
    fn a_clone_of_a_file_backed_tree_is_read_only() {
        let dir = std::env::temp_dir().join(format!("n42-twig-clone-read-only-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("entries.log");
        let mut tree = QmdbCompatTree::new();
        tree.set(key(1), b"one".to_vec()).unwrap();
        tree.set_entry_file(&path).unwrap();
        let (_, undo) = tree
            .apply_sorted_ops_recorded(vec![QmdbOperation { key: key(2), value: Some(b"two".to_vec()) }])
            .unwrap();
        tree.flush_entries_for_sync().unwrap();
        struct Never;
        impl TruncationGuard for Never {
            fn before_truncate(&self, _new_len: u64) {
                panic!("a clone must not tell the original's guard");
            }
        }
        tree.set_truncation_guard(Some(std::sync::Arc::new(Never)));
        let file_len = std::fs::metadata(&path).unwrap().len();

        let mut clone = tree.try_clone().unwrap();
        assert_eq!(clone.root(), tree.root());
        assert!(clone.truncation_guard.is_none());
        assert!(matches!(clone.set(key(3), b"three".to_vec()), Err(QmdbOperationError::Store(_))));
        let mut copy = tree.clone();
        assert!(copy.apply_sorted_ops(vec![QmdbOperation { key: key(4), value: Some(vec![4]) }]).is_err());
        let mut undone = tree.clone();
        assert!(undone.apply_undo(&undo).is_err(), "a clone does not cut the file");
        assert_eq!(std::fs::metadata(&path).unwrap().len(), file_len);
        drop((clone, copy, undone));

        tree.set_truncation_guard(None);
        tree.set(key(5), b"five".to_vec()).unwrap();
        tree.flush_entries_for_sync().unwrap();
        assert!(std::fs::metadata(&path).unwrap().len() > file_len, "the original still appends");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn split_commitment_freezes_deleted_leaf() {
        let mut tree = QmdbCompatTree::new();
        tree.set(key(1), b"first".to_vec()).unwrap();
        let inserted_root = tree.root();

        let nulls = null_level();
        let mut leaf_root = hash_leaf(&key(1), b"first");
        for sibling in nulls.iter().take(TWIG_HEIGHT) {
            leaf_root = hash_node(&leaf_root, sibling);
        }
        let mut active_bits = [0u8; BITS_BYTES];
        active_bits[0] = 1;
        assert_eq!(
            inserted_root,
            hash_node(&leaf_root, &hash_bits(&active_bits))
        );

        assert!(tree.delete(&key(1)));
        let deleted_root = tree.root();
        assert_ne!(inserted_root, deleted_root);
        // Crucially, the leaf root is still the original leaf hash; only the
        // bitmap changes. This is where legacy TwigTree intentionally differs.
        assert_eq!(
            deleted_root,
            hash_node(&leaf_root, &hash_bits(&[0; BITS_BYTES]))
        );
        assert_eq!(tree.next_slot(), 1);
    }

    #[test]
    fn snapshot_preserves_dead_slots_and_root() {
        let mut tree = QmdbCompatTree::new();
        tree.set(key(1), b"old".to_vec()).unwrap();
        tree.set(key(1), b"new".to_vec()).unwrap();
        tree.delete(&key(1));
        let root = tree.root();
        let snapshot = tree.snapshot();
        assert_eq!(snapshot.entries.len(), 2);
        assert!(snapshot.entries.iter().all(|entry| !entry.active));
        assert_eq!(
            QmdbCompatTree::from_snapshot(&snapshot).unwrap().root(),
            root
        );
    }

    #[test]
    fn slot_snapshot_preserves_positions_and_rejects_sparse_history() {
        let mut tree = QmdbCompatTree::new();
        tree.set(key(1), b"old".to_vec()).unwrap();
        tree.set(key(1), b"new".to_vec()).unwrap();
        let snapshot = tree.snapshot();
        let slot_snapshot = QmdbSlotSnapshot {
            next_slot: snapshot.next_slot,
            entries: snapshot
                .entries
                .iter()
                .enumerate()
                .map(|(slot, entry)| QmdbSlotEntry {
                    slot: slot as u64,
                    key: entry.key,
                    value: entry.value.clone(),
                    active: entry.active,
                })
                .collect(),
        };
        assert_eq!(
            QmdbCompatTree::from_slot_snapshot(&slot_snapshot)
                .unwrap()
                .root(),
            tree.root()
        );

        let mut sparse = slot_snapshot;
        sparse.entries.remove(0);
        assert!(matches!(
            QmdbCompatTree::from_slot_snapshot(&sparse),
            Err(QmdbSnapshotError::NonContiguousSlotLog {
                expected: 0,
                got: 1
            })
        ));
    }

    #[test]
    fn decodes_and_verifies_gov5_v2_proof_layout() {
        let mut tree = QmdbCompatTree::new();
        tree.set(key(7), b"proof-value".to_vec()).unwrap();
        let root = tree.root();

        let nulls = null_level();
        let mut encoded = Vec::new();
        encoded.push(PROOF_CODEC_VERSION);
        encoded.extend_from_slice(&key(7));
        encoded.extend_from_slice(&0_u64.to_le_bytes());
        encoded.push(TWIG_HEIGHT as u8);
        // Slot zero is a left child at every level, so every sibling is the
        // all-null subtree of the corresponding height.
        for sibling in nulls.iter().take(TWIG_HEIGHT) {
            encoded.extend_from_slice(sibling);
        }
        let mut bits = [0_u8; BITS_BYTES];
        bits[0] = 1;
        encoded.extend_from_slice(&bits);
        encoded.push(0); // one twig: no upper path
        encoded.extend_from_slice(&(b"proof-value".len() as u32).to_le_bytes());
        encoded.extend_from_slice(b"proof-value");

        let proof = QmdbProof::decode(&encoded).unwrap();
        assert!(proof.verify_for_key(&root, &key(7)));
        assert!(!proof.verify_for_key(&root, &key(8)));

        let mut unauthenticated_slot = proof.clone();
        unauthenticated_slot.slot += TWIG_SIZE as u64;
        assert!(!unauthenticated_slot.verify_for_key(&root, &key(7)));

        let mut dead = proof.clone();
        dead.active_bits[0] = 0;
        assert!(!dead.verify_for_key(&root, &key(7)));
        encoded.push(0);
        assert!(matches!(
            QmdbProof::decode(&encoded),
            Err(QmdbProofCodecError::TrailingBytes(1))
        ));
    }

    #[test]
    fn generated_proof_roundtrips_exact_codec_and_root() {
        let mut tree = QmdbCompatTree::new();
        let indexed_key = |index: u64| {
            let mut out = [0_u8; 32];
            out[..8].copy_from_slice(&index.to_le_bytes());
            out
        };
        for index in 0..(TWIG_SIZE + 3) {
            tree.set(indexed_key(index as u64), index.to_le_bytes().to_vec()).unwrap();
        }
        let query = indexed_key((TWIG_SIZE + 1) as u64);
        let proof = tree.prove(&query).expect("active key has proof");
        assert!(proof.verify_for_key(&tree.root(), &query));
        let encoded = proof.encode().unwrap();
        assert_eq!(QmdbProof::decode(&encoded).unwrap(), proof);
        assert!(tree.prove(&indexed_key(u64::MAX)).is_none());
    }

    /// The version byte is the only marker a v2 proof carries
    /// (`docs/PROOF_TRUST_INVENTORY.md`): every other value is refused before
    /// any field is read, including the v1 layout this one replaced.
    #[test]
    fn proof_codec_refuses_every_other_version_byte() {
        let mut tree = QmdbCompatTree::new();
        tree.set(key(7), b"proof-value".to_vec()).unwrap();
        let encoded = tree.prove(&key(7)).unwrap().encode().unwrap();
        assert_eq!(encoded[0], PROOF_CODEC_VERSION);
        for version in (0..=u8::MAX).filter(|v| *v != PROOF_CODEC_VERSION) {
            let mut other = encoded.clone();
            other[0] = version;
            assert_eq!(QmdbProof::decode(&other), Err(QmdbProofCodecError::UnsupportedVersion(version)));
        }
    }
}

#[cfg(test)]
mod undo_tests {
    //! The property gov5's `ApplyUndo` exists for: after a revert the tree is
    //! *byte-identical* to one that never saw the block — not merely equal in
    //! state — so a competing block re-applied afterwards lands on the same
    //! slots as it does on a node that only ever applied the winner.

    use super::*;

    fn key(n: u64) -> Hash {
        let mut key = [0u8; 32];
        key[..8].copy_from_slice(&n.to_be_bytes());
        *blake3::hash(&key).as_bytes()
    }

    fn sets(range: std::ops::Range<u64>, tag: u8) -> Vec<QmdbOperation> {
        range
            .map(|n| QmdbOperation {
                key: key(n),
                value: Some(vec![tag, n as u8]),
            })
            .collect()
    }

    fn seeded(n: u64) -> QmdbCompatTree {
        let mut tree = QmdbCompatTree::new();
        tree.apply_sorted_ops(sets(0..n, 0xA0)).unwrap();
        tree
    }

    #[test]
    fn a_reverted_block_leaves_no_trace() {
        let mut tree = seeded(10);
        let before_root = tree.root();
        let before_slot = tree.next_slot();
        let before_len = tree.len();

        // Overwrite three, delete two, append four.
        let mut ops = sets(2..5, 0xB0);
        ops.push(QmdbOperation { key: key(7), value: None });
        ops.push(QmdbOperation { key: key(8), value: None });
        ops.extend(sets(20..24, 0xC0));
        let (after_root, undo) = tree.apply_sorted_ops_recorded(ops).unwrap();
        assert_ne!(after_root, before_root);
        assert_eq!(undo.prev_next_slot, before_slot);
        assert_eq!(undo.entries.len(), 5, "three overwrites and two deletes deactivated a slot each");
        assert_eq!(undo.appended_keys.len(), 7, "three overwrites and four inserts appended");

        tree.apply_undo(&undo).unwrap();
        assert_eq!(tree.root(), before_root, "root is restored byte for byte");
        assert_eq!(tree.next_slot(), before_slot, "the append cursor is rewound");
        assert_eq!(tree.len(), before_len);
        assert_eq!(tree.get(&key(2)), Some(&[0xA0, 2][..]), "an overwritten key holds its old value");
        assert_eq!(tree.get(&key(7)), Some(&[0xA0, 7][..]), "a deleted key is back");
        assert!(tree.get(&key(20)).is_none(), "an appended key is gone");
        // And a proof at a revived slot verifies against the restored root.
        let proof = tree.prove(&key(7)).expect("revived key has a leaf");
        assert!(proof.verify_for_key(&tree.root(), &key(7)));
    }

    /// The sibling-switch case from gov5's comment on `RevertBlock`.
    #[test]
    fn a_sibling_applied_after_a_revert_matches_a_node_that_never_saw_the_loser() {
        let loser = || {
            let mut ops = sets(1..3, 0xB0);
            ops.push(QmdbOperation { key: key(5), value: None });
            ops
        };
        let winner = || sets(4..6, 0xC0);

        let mut honest = seeded(10);
        let honest_root = honest.apply_sorted_ops(winner()).unwrap();

        let mut reorged = seeded(10);
        let (_, undo) = reorged.apply_sorted_ops_recorded(loser()).unwrap();
        reorged.apply_undo(&undo).unwrap();
        let reorged_root = reorged.apply_sorted_ops(winner()).unwrap();

        assert_eq!(reorged_root, honest_root);
        assert_eq!(reorged.snapshot(), honest.snapshot(), "not just the root: the whole layout");

        // And without the revert it forks, which is the whole reason for it.
        let mut naive = seeded(10);
        naive.apply_sorted_ops(loser()).unwrap();
        assert_ne!(naive.apply_sorted_ops(winner()).unwrap(), honest_root);
    }

    #[test]
    fn reverting_deeper_applies_records_newest_first() {
        let mut tree = seeded(10);
        let root0 = tree.root();
        let (root1, undo1) = tree.apply_sorted_ops_recorded(sets(0..3, 0xB1)).unwrap();
        let (_, undo2) = tree.apply_sorted_ops_recorded(sets(1..4, 0xB2)).unwrap();
        let (_, undo3) = tree.apply_sorted_ops_recorded(sets(2..5, 0xB3)).unwrap();

        tree.apply_undo(&undo3).unwrap();
        tree.apply_undo(&undo2).unwrap();
        assert_eq!(tree.root(), root1);
        tree.apply_undo(&undo1).unwrap();
        assert_eq!(tree.root(), root0);
    }

    /// Appends that cross into a new twig must drop that twig on revert, and a
    /// twig the cursor cuts through must be rebuilt, not merely bit-flipped.
    #[test]
    fn a_revert_across_a_twig_boundary_restores_the_twig_count() {
        let mut tree = seeded((TWIG_SIZE as u64) - 5);
        let before_root = tree.root();
        let twigs_before = tree.twigs.len();
        assert_eq!(twigs_before, 1);

        let (_, undo) = tree.apply_sorted_ops_recorded(sets(5000..5100, 0xD0)).unwrap();
        assert_eq!(tree.twigs.len(), 2, "the appends spilled into a second twig");

        tree.apply_undo(&undo).unwrap();
        assert_eq!(tree.twigs.len(), 1, "the spilled twig is dropped");
        assert_eq!(tree.root(), before_root);
    }

    #[test]
    fn a_key_appended_and_deleted_in_one_block_is_simply_gone() {
        let mut tree = seeded(4);
        let before_root = tree.root();
        // apply_sorted_ops refuses duplicate keys, so do the two steps by hand.
        tree.start_undo_recording();
        tree.set(key(99), vec![1]).unwrap();
        assert!(tree.delete(&key(99)));
        let undo = tree.stop_undo_recording().unwrap();
        assert_eq!(undo.entries.len(), 1, "the delete recorded a deactivation");
        assert!(undo.entries[0].slot >= undo.prev_next_slot, "of a slot the block itself appended");

        tree.apply_undo(&undo).unwrap();
        assert_eq!(tree.root(), before_root);
        assert!(tree.get(&key(99)).is_none());
    }

    #[test]
    fn a_record_from_another_history_is_refused_without_mutating() {
        let mut tree = seeded(10);
        let root = tree.root();
        let mut other = seeded(10);
        other.apply_sorted_ops(sets(0..1, 0xEE)).unwrap();
        let (_, foreign) = other.apply_sorted_ops_recorded(sets(0..1, 0xEF)).unwrap();
        // `foreign` revives slot 10 as key(0)/[0xEE,0]; this tree's slot 10
        // does not exist at all — its cursor is 10.
        assert!(matches!(tree.apply_undo(&foreign), Err(QmdbUndoError::Ahead { .. })));
        assert_eq!(tree.root(), root);

        // A record whose cursor fits but whose revival names the wrong value.
        let (_, mut mine) = tree.apply_sorted_ops_recorded(sets(0..1, 0xB0)).unwrap();
        let revived = mine.entries[0].slot;
        mine.entries[0].value = vec![0xFF];
        assert_eq!(tree.apply_undo(&mine), Err(QmdbUndoError::EntryMismatch { slot: revived }));
    }

    #[test]
    fn a_revert_while_recording_is_refused() {
        let mut tree = seeded(3);
        let (_, undo) = tree.apply_sorted_ops_recorded(sets(0..1, 0xB0)).unwrap();
        tree.start_undo_recording();
        assert_eq!(tree.apply_undo(&undo), Err(QmdbUndoError::RecordingActive));
        tree.stop_undo_recording();
        tree.apply_undo(&undo).unwrap();
    }

    /// A splitmix64 step: the tests' deterministic randomness.
    fn mix(state: &mut u64) -> u64 {
        *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = *state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// `N42_ROOT_UPPER_DIRTY`'s refresh: over 100,000 twigs with ~5,000
    /// changed a round, refreshing the changed ids only lands on the full fold
    /// and on what the full scan lands on.
    #[test]
    fn upper_tree_dirty_refresh_equals_the_full_fold() {
        let count = 100_000usize;
        let leaf = |i: usize, round: u64| *blake3::hash(&[(i as u64).to_le_bytes(), round.to_le_bytes()].concat()).as_bytes();
        let mut roots: Vec<Hash> = (0..count).map(|i| leaf(i, 0)).collect();
        let cap = count.next_power_of_two();
        let mut dirty_only = UpperTree::default();
        dirty_only.rebuild(cap, count, |i| roots[i]);
        let mut scanned = dirty_only.clone();
        assert_eq!(dirty_only.nodes[1], fold_portable_twig_roots(&roots));
        let mut state = 42u64;
        for round in 1..=4u64 {
            let mut ids: Vec<usize> = (0..5_000).map(|_| (mix(&mut state) % count as u64) as usize).collect();
            // A dense run as well: the block's tail twigs.
            ids.extend(count - 9..count);
            ids.sort_unstable();
            ids.dedup();
            for (n, id) in ids.iter().enumerate() {
                // Every tenth marked twig keeps its root: a mark is not a change.
                if n % 10 != 0 {
                    roots[*id] = leaf(*id, round);
                }
            }
            let root_of = |i: usize| roots.get(i).copied().unwrap_or(NULL_HASH);
            dirty_only.refresh(ids.iter().copied(), root_of);
            scanned.refresh(0..cap, root_of);
            let full = fold_portable_twig_roots(&roots);
            assert_eq!(dirty_only.nodes[1], full, "round {round}: dirty-only refresh");
            assert_eq!(scanned.nodes[1], full, "round {round}: full scan");
            assert!(dirty_only.nodes == scanned.nodes, "round {round}: every level agrees");
        }
    }

    /// `N42_CEILING_SKIP_ROOT` (bench-only): a non-recorded apply (the
    /// genesis alloc) keeps its real root; block applies give the stand-in,
    /// the same on two trees fed the same blocks, the same again on a replay
    /// after an undo, the parent's after the undo; and every value a read
    /// needs is where the real apply puts it.
    #[test]
    fn ceiling_skip_root_keeps_the_entries_and_agrees_between_trees() {
        let mut real = QmdbCompatTree::new();
        let mut a = QmdbCompatTree::new();
        let mut b = QmdbCompatTree::new();
        real.apply_sorted_ops(sets(0..5_000, 0xA0)).unwrap();
        set_ceiling_skip_root_on_this_thread(Some(true));
        a.apply_sorted_ops(sets(0..5_000, 0xA0)).unwrap();
        b.apply_sorted_ops(sets(0..5_000, 0xA0)).unwrap();
        let genesis = real.root();
        assert_eq!(a.root(), genesis, "the alloc's apply is not a block apply");
        let mut state = 11u64;
        let mut next = 5_000u64;
        let mut parent_root = genesis;
        for block in 0..8u64 {
            let mut keys: Vec<u64> = (0..40).map(|_| mix(&mut state) % next).collect();
            keys.sort_unstable();
            keys.dedup();
            let mut ops: Vec<QmdbOperation> = keys
                .iter()
                .map(|n| QmdbOperation {
                    key: key(*n),
                    value: if *n % 17 == 3 { None } else { Some(vec![0xC0 ^ block as u8, *n as u8]) },
                })
                .collect();
            ops.extend(sets(next..next + 200, 0xE0 ^ block as u8));
            next += 200;
            ops.sort_by_key(|op| op.key);
            set_parallel_apply_on_this_thread(Some(block % 2 == 1));
            let (root_a, undo_a) = a.apply_sorted_ops_recorded(ops.clone()).unwrap();
            let (root_b, _) = b.apply_sorted_ops_recorded(ops.clone()).unwrap();
            set_ceiling_skip_root_on_this_thread(Some(false));
            let (root_real, _) = real.apply_sorted_ops_recorded(ops.clone()).unwrap();
            set_ceiling_skip_root_on_this_thread(Some(true));
            set_parallel_apply_on_this_thread(None);
            assert_eq!(root_a, root_b, "block {block}: two trees agree");
            assert_ne!(root_a, root_real, "block {block}: a stand-in, not the real root");
            assert_ne!(root_a, parent_root, "block {block}: moves with the block");
            assert_eq!(a.root(), root_a, "block {block}: a root read answers the stand-in");
            for op in &ops {
                assert_eq!(a.get(&op.key), real.get(&op.key), "block {block}: the entries are the real apply's");
            }
            // Undone, the tree answers its parent's root; replayed, the same
            // stand-in again.
            a.apply_undo(&undo_a).unwrap();
            assert_eq!(a.root(), parent_root, "block {block}: undone to the parent");
            let (replayed, _) = a.apply_sorted_ops_recorded(ops).unwrap();
            assert_eq!(replayed, root_a, "block {block}: a replay gives the same stand-in");
            parent_root = root_a;
        }
        set_ceiling_skip_root_on_this_thread(None);
    }

    /// The block apply with `N42_ROOT_UPPER_DIRTY` on, through overwrites,
    /// deletes, appends past capacity changes, one-off sets and undos (each of
    /// which leaves the cache out of step until the next full scan): every
    /// root equals the full fold and the root of the same history with the
    /// switch off.
    #[test]
    fn dirty_only_upper_refresh_matches_the_full_scan_over_blocks() {
        // ~29 twigs to start, crossing a capacity of 32 on the way, and few
        // overwrites a block: most twigs are clean in any one block, so a
        // twig left out of step by an undo or a set would show.
        let mut on = QmdbCompatTree::new();
        let mut off = QmdbCompatTree::new();
        on.apply_sorted_ops(sets(0..60_000, 0xA0)).unwrap();
        off.apply_sorted_ops(sets(0..60_000, 0xA0)).unwrap();
        let mut state = 7u64;
        let mut next = 60_000u64;
        let mut undos = Vec::new();
        for block in 0..24u64 {
            let mut keys: Vec<u64> = (0..30).map(|_| mix(&mut state) % next).collect();
            keys.sort_unstable();
            keys.dedup();
            let mut ops: Vec<QmdbOperation> = keys
                .iter()
                .map(|n| QmdbOperation {
                    key: key(*n),
                    value: if *n % 13 == 5 { None } else { Some(vec![0xC0 ^ block as u8, *n as u8]) },
                })
                .collect();
            let appended = 300 + mix(&mut state) % 600;
            let before = next;
            ops.extend(sets(next..next + appended, 0xE0 ^ block as u8));
            next += appended;
            ops.sort_by_key(|op| op.key);
            // Every other block through the parallel apply's writes too.
            set_parallel_apply_on_this_thread(Some(block % 2 == 1));
            set_root_upper_dirty_on_this_thread(Some(true));
            let (root_on, undo_on) = on.apply_sorted_ops_recorded(ops.clone()).unwrap();
            set_root_upper_dirty_on_this_thread(Some(false));
            let (root_off, undo_off) = off.apply_sorted_ops_recorded(ops).unwrap();
            set_root_upper_dirty_on_this_thread(None);
            set_parallel_apply_on_this_thread(None);
            assert_eq!(root_on, root_off, "block {block}: on against off");
            assert_eq!(root_on, on.root_full(), "block {block}: on against the full fold");
            undos.push((undo_on, undo_off));
            match block % 6 {
                // An undo straight into the next apply, with no root read between.
                3 => {
                    let (undo_on, undo_off) = undos.pop().unwrap();
                    on.apply_undo(&undo_on).unwrap();
                    off.apply_undo(&undo_off).unwrap();
                    next = before;
                }
                // A one-off set, again with no root read before the next apply.
                5 => {
                    let n = mix(&mut state) % next;
                    on.set(key(n), vec![0x77, block as u8]).unwrap();
                    off.set(key(n), vec![0x77, block as u8]).unwrap();
                }
                _ => {}
            }
        }
        assert!(on.twig_count() > 32, "the test must cross a capacity of 32 twigs");
        assert_eq!(on.root(), off.root());
        assert_eq!(on.root(), on.root_full());
    }

    /// The cached upper tree against the full fold, as the tree grows through
    /// 1, 2, 4 and 8 twig capacities and is reverted back down block by block.
    #[test]
    fn the_cached_upper_tree_matches_the_full_fold_across_growth_and_reverts() {
        let mut tree = QmdbCompatTree::new();
        let mut roots = vec![tree.root()];
        let mut undos = Vec::new();
        let mut next = 0u64;
        for block in 0..9u64 {
            // Overwrite a spread of earlier keys, delete one, then append new keys.
            let mut ops: Vec<QmdbOperation> = (0..next)
                .step_by(7)
                .take(300)
                .map(|n| QmdbOperation { key: key(n), value: Some(vec![0xD0 ^ block as u8, n as u8]) })
                .collect();
            if next > 0 && block % 2 == 1 {
                let deleted = next / 3;
                ops.retain(|op| op.key != key(deleted));
                ops.push(QmdbOperation { key: key(deleted), value: None });
                ops.sort_by_key(|op| op.key);
            }
            ops.extend(sets(next..next + 1500, 0xE0 ^ block as u8));
            next += 1500;
            let (root, undo) = tree.apply_sorted_ops_recorded(ops).unwrap();
            assert_eq!(root, tree.root_full(), "block {block}: cached root");
            assert_eq!(tree.clone().root(), root, "block {block}: a clone carries the cache");
            let proof = tree.prove(&key(1)).expect("key 1 is live");
            assert!(proof.verify_for_key(&root, &key(1)), "block {block}: proof from the cached levels");
            roots.push(root);
            undos.push(undo);
        }
        assert!(tree.twig_count() > 4, "the test must cross a capacity of four twigs");
        while let Some(undo) = undos.pop() {
            roots.pop();
            tree.apply_undo(&undo).unwrap();
            let root = tree.root();
            assert_eq!(root, tree.root_full(), "after undo to {} blocks", undos.len());
            assert_eq!(Some(&root), roots.last(), "the undo restores the recorded root");
        }
    }

    /// Evicted twigs: the root, a proof, a revival and a truncation cutting
    /// into an evicted twig all agree with a tree that never evicted.
    #[test]
    fn evicted_twig_nodes_rehydrate_for_proofs_revivals_and_truncations() {
        let mut tree = QmdbCompatTree::new();
        let mut never = QmdbCompatTree::new();
        let a = sets(0..7000, 0xA0);
        let root_a = tree.apply_sorted_ops(a.clone()).unwrap();
        assert_eq!(never.apply_sorted_ops(a).unwrap(), root_a);
        // Overwrite the first 3,000 keys (their slots die in evicted twigs)
        // and append 2,000 more.
        let mut b = sets(0..3000, 0xB0);
        b.extend(sets(7000..9000, 0xB1));
        let (root_b, undo_b) = tree.apply_sorted_ops_recorded(b.clone()).unwrap();
        let (never_b, never_undo_b) = never.apply_sorted_ops_recorded(b).unwrap();
        assert_eq!(root_b, never_b);
        // 12,000 slots: five full twigs, evicted even below the block's cursor.
        assert_eq!(tree.evict_twig_nodes(tree.next_slot()), 5);
        assert_eq!(tree.evict_twig_nodes(tree.next_slot()), 0, "the scan resumes where it stopped");
        assert_eq!(tree.trimmed_twigs(), 5);
        assert_eq!(tree.root(), root_b);
        for n in [5000, 8000] {
            let proof = tree.prove(&key(n)).expect("live");
            assert_eq!(Some(&proof), never.prove(&key(n)).as_ref());
            assert!(proof.verify_for_key(&root_b, &key(n)));
        }
        // The undo truncates to slot 7,000 -- inside evicted twig 3 -- and
        // revives slots in evicted twigs 0-2.
        tree.apply_undo(&undo_b).unwrap();
        never.apply_undo(&never_undo_b).unwrap();
        assert_eq!(tree.root(), root_a);
        assert_eq!(tree.root_full(), root_a);
        assert_eq!(tree.prove(&key(10)), never.prove(&key(10)));
        // And on: a block, another eviction, the roots still agree.
        let mut c = sets(100..200, 0xC0);
        c.extend(sets(9000..13000, 0xC1));
        assert_eq!(tree.apply_sorted_ops(c.clone()).unwrap(), never.apply_sorted_ops(c).unwrap());
        tree.evict_twig_nodes(tree.next_slot());
        assert_eq!(tree.root(), never.root());
        assert_eq!(tree.prove(&key(150)), never.prove(&key(150)));
    }

    /// A block applied from one arena ([`QmdbOps`]) is the block applied
    /// from owned operations: the same root, the same undo, the same slots;
    /// and twigs opened on leaf trees recycled from evicted ones hash as
    /// fresh ones do.
    #[test]
    fn arena_operations_and_recycled_twigs_change_nothing() {
        let mut tree = QmdbCompatTree::new();
        let mut owned = QmdbCompatTree::new();
        let mut never = QmdbCompatTree::new();
        let mut next = 0u64;
        for block in 0..6u64 {
            let mut ops = sets(1000 + next..1000 + next + 3000, 0xD0 ^ block as u8);
            ops.extend(sets(block * 100..block * 100 + 50, 0xE0 ^ block as u8));
            ops.push(QmdbOperation { key: key(block * 100 + 60), value: None });
            ops.push(QmdbOperation { key: key(block * 100 + 61), value: Some(Vec::new()) });
            next += 3000;
            // Unsorted on purpose: both forms sort a copy.
            let arena = QmdbOps::from(ops.as_slice());
            let (root, undo) = tree.apply_ops_recorded(&arena).unwrap();
            let (root_owned, undo_owned) = owned.apply_sorted_slice_recorded(&ops).unwrap();
            assert_eq!((root, &undo), (root_owned, &undo_owned), "block {block}");
            assert_eq!(never.apply_sorted_ops(ops).unwrap(), root);
            // Revert and re-apply from the arena: the same slots and root.
            tree.apply_undo(&undo).unwrap();
            assert_eq!(tree.apply_ops_recorded(&arena).unwrap(), (root, undo));
            tree.evict_twig_nodes(tree.next_slot());
            owned.evict_twig_nodes(owned.next_slot());
        }
        assert_eq!(tree.root(), never.root());
        assert_eq!(tree.root_full(), never.root());
        assert_eq!(tree.prove(&key(17_500)), never.prove(&key(17_500)));
        let duplicate = QmdbOps::from(vec![
            QmdbOperation { key: key(1), value: None },
            QmdbOperation { key: key(1), value: Some(vec![1]) },
        ]);
        assert_eq!(tree.apply_ops_recorded(&duplicate).map(|_| ()), Err(QmdbOperationError::DuplicateKey(key(1))));
    }
}
