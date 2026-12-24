// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Starting a QMDB node at a chain's head instead of at its genesis.
//!
//! A member joining a long chain cannot afford to re-execute it: its
//! execution layer is fed over the Engine API and that path starts at
//! genesis. What it can take instead is the chain's state at the head —
//! gov5's `n42-reth-state-dump` writes it as reth's `init-state` JSONL plus
//! the head's header as RLP, and `n42-qmdb-export` writes the QMDB slot log
//! as the cross-client portable snapshot — and start from there. `init`
//! builds a datadir from those three files; `export` writes the same three
//! from a datadir, which is how a Rust node hands its state on.
//!
//! reth's own `init-state --without-evm` does the same for Ethereum, up to
//! one thing: it recomputes the Merkle root and compares it with the header,
//! and on a QMDB chain the header's root is the forest's, not the trie's. So
//! the header check here is against the forest rebuilt from the portable
//! snapshot, and the trie tables stay empty, as they are on any QMDB node.
//! That forest also authenticates the dump: every account and slot written
//! must be its leaf, and every live leaf must be written (gov5's exporter
//! makes the same two checks, `verifyExportValue` / `verifyExportCoverage`).

use alloy_consensus::Header;
use alloy_genesis::GenesisAccount;
use alloy_primitives::{Address, B256};
use clap::{Parser, Subcommand};
use eyre::{bail, Context as _};
use n42::snapshot_bundle as bundle;
use n42_engine_types::N42Node;
use n42_qmdb_reth::{import_sign, state_scheme, N42ChainSpecParser, QmdbNodeState, StateScheme};
use n42_twig_core::qmdb_compat::{
    encode_gov5_account_value, gov5_account_key, gov5_storage_key, import_portable_stream, remove_entry_files,
    PortableFormat, QmdbCompatTree, QmdbPortableTree, verify_portable_stream, verify_portable_stream_with,
};
use reth_chainspec::EthChainSpec;
use reth_cli_commands::common::{AccessRights, Environment, EnvironmentArgs};
use alloy_primitives::{keccak256, map::B256Set, U256};
use reth_db_api::{
    cursor::DbCursorRW,
    models::{
        storage_sharded_key::StorageShardedKey, AccountBeforeTx, IntegerList, ShardedKey,
        StorageBeforeTx,
    },
    tables,
    transaction::{DbTx, DbTxMut},
};
use reth_primitives_traits::{Account, Bytecode, SealedHeader, StorageEntry};
use reth_provider::{
    providers::StaticFileWriter as _, BlockHashReader, BlockNumReader, ChainStateBlockWriter, DBProvider,
    DatabaseProviderFactory, HeaderProvider, RocksDBProviderFactory, StaticFileProviderFactory,
    StorageSettingsCache,
};
use reth_static_file_types::StaticFileSegment;
use std::{
    fs,
    io::{BufRead, BufReader},
    path::PathBuf,
};

#[derive(Debug, Parser)]
#[command(name = "n42-init-snapshot", about = "Start a QMDB node from a chain's head")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Builds an empty datadir at the snapshot's block.
    Init(InitArgs),
    /// Writes a datadir's head state as a snapshot.
    Export(ExportArgs),
    /// Completes an exported bundle with its anchor: header P+1, the
    /// `CommitQC` on P+1 or later and the headers below it (`commit-qc.bin`),
    /// and the manifest.
    Anchor(AnchorArgs),
}

#[derive(Debug, Parser)]
struct AnchorArgs {
    /// The chain (a genesis path).
    #[arg(long, value_name = "CHAIN_OR_PATH")]
    chain: String,
    /// The bundle directory `export --bundle` wrote.
    #[arg(long, value_name = "DIR")]
    bundle: PathBuf,
    /// Headers max(P-255, 1)..P+k, k past the first one embedding a `CommitQC`
    /// on P+1 or later (hex lines, e.g. `debug_getRawHeader`, or raw RLP).
    #[arg(long, value_name = "HEADERS")]
    headers: PathBuf,
}

/// [`N42ChainSpecParser`] over the node's header: the node type opened here
/// stores `N42Header`, so its chain spec is [`n42_header::N42ChainSpec`].
#[derive(Debug, Clone, Copy, Default)]
struct SnapshotChainSpecParser;

impl reth_cli::chainspec::ChainSpecParser for SnapshotChainSpecParser {
    type ChainSpec = n42_header::N42ChainSpec;

    const SUPPORTED_CHAINS: &'static [&'static str] =
        <N42ChainSpecParser as reth_cli::chainspec::ChainSpecParser>::SUPPORTED_CHAINS;

    fn parse(s: &str) -> eyre::Result<std::sync::Arc<Self::ChainSpec>> {
        let spec = <N42ChainSpecParser as reth_cli::chainspec::ChainSpecParser>::parse(s)?;
        Ok(std::sync::Arc::new(n42_header::N42ChainSpec::from(spec)))
    }
}

#[derive(Debug, Parser)]
struct InitArgs {
    #[command(flatten)]
    env: EnvironmentArgs<SnapshotChainSpecParser>,
    /// reth `init-state` JSONL: `{"root": ...}` then one account per line.
    #[arg(long, value_name = "STATE_JSONL", required_unless_present = "bundle")]
    state: Option<PathBuf>,
    /// The head's header, RLP (raw or hex).
    #[arg(long, value_name = "HEADER_RLP", required_unless_present = "bundle")]
    header: Option<PathBuf>,
    /// The cross-client portable QMDB snapshot at the same head.
    #[arg(long, value_name = "SNAPSHOT", required_unless_present = "bundle")]
    qmdb: Option<PathBuf>,
    /// A profile-1 snapshot bundle directory (gov5's layout,
    /// `bin/n42/src/snapshot_bundle.rs`): stands for the four files and the
    /// `CommitQC`, and its manifest is checked.
    #[arg(long, value_name = "DIR", conflicts_with_all = ["state", "header", "qmdb", "anchor", "commit_qc"])]
    bundle: Option<PathBuf>,
    /// Under deferred execution (depth 1): the head's child N+1 and the
    /// headers after it, RLP (raw, concatenated, or one hex string per line;
    /// e.g. `debug_getRawHeader` of N+1..N+4 from a member). Header N carries
    /// the state after N-1; the state after N, which the snapshot holds, is
    /// certified by N+1, and so are N's receipts root, bloom, gas used and
    /// requests hash. N+1 is trusted only once a `CommitQC` names it or a
    /// descendant: one embedded in a later header of this file, or `--commit-qc`.
    #[arg(long, value_name = "HEADERS_RLP")]
    anchor: Option<PathBuf>,
    /// Headers below the head, max(N-255, 1)..N-1 at least (hex lines or raw
    /// RLP): written as the real headers of those numbers, so BLOCKHASH reads
    /// the right hashes; init refuses fewer. A bundle supplies them from
    /// `commit-qc.bin`.
    #[arg(long, value_name = "HEADERS_RLP", conflicts_with = "bundle")]
    ancestors: Option<PathBuf>,
    /// A `CommitQC` (gov5's wire encoding, raw or hex) naming N+1 or a later
    /// header of `--anchor`, when no anchor header embeds one.
    #[arg(long, value_name = "QC")]
    commit_qc: Option<PathBuf>,
    /// With `--bundle`: the validator's consensus datadir (`h2_validator
    /// --datadir`). The bundle's checked `commit-qc.bin` is copied there as
    /// `cp1-anchor-qc.bin`; a validator with no consensus journal re-verifies
    /// it at start, locks on its `CommitQC` and enters its view + 1
    /// (`crates/n42/h2-node/src/cp1_anchor.rs`).
    #[arg(long, value_name = "DIR", requires = "bundle")]
    consensus_datadir: Option<PathBuf>,
    /// Every member of the chain starts new from this bundle: refuses one
    /// without `next-block.rlp`, the body of the block after the snapshot,
    /// which no other member could serve then.
    #[arg(long, requires = "consensus_datadir")]
    all_members_new: bool,
}

#[derive(Debug, Parser)]
struct ExportArgs {
    #[command(flatten)]
    env: EnvironmentArgs<SnapshotChainSpecParser>,
    /// Where the state JSONL (reth `init-state`, gov5's `n42-reth-state-dump`
    /// format) goes; the head's header goes to `<out>.header.rlp`.
    #[arg(long, value_name = "STATE_JSONL", required_unless_present = "bundle")]
    out: Option<PathBuf>,
    /// Where the portable QMDB snapshot goes.
    #[arg(long, value_name = "SNAPSHOT", required_unless_present = "bundle")]
    qmdb_out: Option<PathBuf>,
    /// Write gov5's bundle layout into this directory instead
    /// (`state.jsonl`, `state.jsonl.header.rlp`, `qmdb.bin`, `block.rlp`);
    /// `anchor` adds `next-header.rlp`, `commit-qc.bin` and `bundle.json`.
    #[arg(long, value_name = "DIR", conflicts_with_all = ["out", "qmdb_out"])]
    bundle: Option<PathBuf>,
    /// The portable layout: `v1` (every slot's key and value; refused on a
    /// compacted tree) or `v2` (the tombstone layout,
    /// `docs/QMDB_COMPACTION_DESIGN.md` section 6). Unset: v1, or v2 when the
    /// tree has compacted twigs.
    #[arg(long, value_name = "v1|v2")]
    format: Option<PortableFormat>,
}

/// One account line of the JSONL, as reth's `init-state` reads it, except
/// that its storage is read as [`Slots`].
#[derive(Debug, serde::Deserialize)]
#[serde(from = "RawDumpLine")]
struct DumpLine {
    address: Address,
    account: GenesisAccount,
}

#[derive(serde::Deserialize)]
struct RawDumpLine {
    address: Address,
    /// Taken here, before `account` sees it.
    #[serde(default)]
    storage: Option<Slots<false>>,
    #[serde(flatten)]
    account: GenesisAccount,
}

impl From<RawDumpLine> for DumpLine {
    fn from(raw: RawDumpLine) -> Self {
        let account = GenesisAccount { storage: raw.storage.map(|slots| slots.0), ..raw.account };
        Self { address: raw.address, account }
    }
}

/// An account line of a [`bundle::FORMAT_2`] dump: these five names, each at
/// most once, and every value in its written form.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct StrictDumpLine {
    address: String,
    #[serde(default = "zero_quantity")]
    balance: String,
    #[serde(default = "zero_quantity")]
    nonce: String,
    #[serde(default = "no_code")]
    code: String,
    #[serde(default)]
    storage: Slots<true>,
}

fn zero_quantity() -> String {
    "0x0".to_owned()
}

fn no_code() -> String {
    "0x".to_owned()
}

impl TryFrom<StrictDumpLine> for DumpLine {
    type Error = eyre::Report;

    fn try_from(row: StrictDumpLine) -> eyre::Result<Self> {
        fn digits<'a>(name: &str, text: &'a str, form: impl Fn(usize) -> bool) -> eyre::Result<&'a str> {
            text.strip_prefix("0x")
                .filter(|digits| form(digits.len()) && digits.bytes().all(|b| b.is_ascii_hexdigit()))
                .ok_or_else(|| eyre::eyre!("{name} is {text:?}, not in its form"))
        }
        let address = digits("address", &row.address, |len| len == 40)?.parse()?;
        let balance = U256::from_str_radix(digits("balance", &row.balance, |len| (1..=64).contains(&len))?, 16)?;
        let nonce = u64::from_str_radix(digits("nonce", &row.nonce, |len| (1..=16).contains(&len))?, 16)?;
        let code = alloy_primitives::hex::decode(digits("code", &row.code, |len| len.is_multiple_of(2))?)?;
        let account = GenesisAccount {
            nonce: Some(nonce),
            balance,
            code: (!code.is_empty()).then(|| code.into()),
            storage: (!row.storage.0.is_empty()).then_some(row.storage.0),
            ..Default::default()
        };
        Ok(Self { address, account })
    }
}

/// Refuses a strict dump's line that is not a JSON object: a struct is read
/// from an array of its values too.
fn check_object(line: &str) -> eyre::Result<()> {
    if !line.trim_start().starts_with('{') {
        bail!("not a JSON object");
    }
    Ok(())
}

/// One line of the dump after the first; `None` for an empty line, which a
/// strict dump does not have.
fn dump_line(line: &str, strict: bool) -> eyre::Result<Option<DumpLine>> {
    if strict {
        check_object(line).wrap_err("account line")?;
        let row: StrictDumpLine = serde_json::from_str(line).wrap_err("account line")?;
        return row.try_into().map(Some).wrap_err("account line");
    }
    if line.trim().is_empty() {
        return Ok(None);
    }
    serde_json::from_str(line).map(Some).wrap_err("account line")
}

/// An account's storage rows: each slot written out as `0x` and 64 hex
/// digits, and none twice. A map read the usual way keeps one of two equal
/// keys and says nothing. `STRICT`: each value is written out so too.
#[derive(Default)]
struct Slots<const STRICT: bool>(std::collections::BTreeMap<B256, B256>);

impl<'de, const STRICT: bool> serde::Deserialize<'de> for Slots<STRICT> {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::Error as _;
        struct Rows<const STRICT: bool>;
        impl<'de, const STRICT: bool> serde::de::Visitor<'de> for Rows<STRICT> {
            type Value = Slots<STRICT>;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a map of storage slots")
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut slots = std::collections::BTreeMap::new();
                while let Some(key) = map.next_key::<std::borrow::Cow<'de, str>>()? {
                    let slot = bundle::hash_text(&key)
                        .ok_or_else(|| A::Error::custom(format!("storage slot {key:?} is not 0x and 64 hex digits")))?;
                    let value = if STRICT {
                        let text = map.next_value::<std::borrow::Cow<'de, str>>()?;
                        bundle::hash_text(&text).ok_or_else(|| {
                            A::Error::custom(format!("storage slot {slot}: the value {text:?} is not 0x and 64 hex digits"))
                        })?
                    } else {
                        let value = map.next_value::<alloy_primitives::Bytes>()?;
                        if value.len() > 32 {
                            return Err(A::Error::custom(format!("storage slot {slot}: a value of {} bytes", value.len())));
                        }
                        B256::left_padding_from(&value)
                    };
                    if slots.insert(slot, value).is_some() {
                        return Err(A::Error::custom(format!("storage slot {slot} stands twice in one account")));
                    }
                }
                Ok(Slots(slots))
            }
        }
        deserializer.deserialize_map(Rows::<STRICT>)
    }
}

#[derive(Debug, serde::Deserialize)]
struct RootLine {
    root: B256,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct StrictRootLine {
    root: String,
}

/// The dump's first line; `strict`: the root, written out, and nothing else.
fn root_of_line(line: &str, strict: bool) -> eyre::Result<B256> {
    if !strict {
        return Ok(serde_json::from_str::<RootLine>(line)?.root);
    }
    check_object(line)?;
    let StrictRootLine { root } = serde_json::from_str(line)?;
    bundle::hash_text(&root).ok_or_else(|| eyre::eyre!("the root {root:?} is not 0x and 64 hex digits"))
}

fn ends_with_newline(path: &std::path::Path) -> eyre::Result<bool> {
    use std::io::{Read as _, Seek as _};
    let mut file = fs::File::open(path)?;
    file.seek(std::io::SeekFrom::End(-1))?;
    let mut last = [0];
    file.read_exact(&mut last)?;
    Ok(last == *b"\n")
}

/// Whether the bundle these manifest fields are from is read as
/// [`bundle::FORMAT_2`].
fn is_format_2(manifest: &ManifestCounts) -> bool {
    manifest.get("format").is_some_and(|format| format == bundle::FORMAT_2)
}

/// Accounts plus storage slots written before a commit.
const COMMIT_UNITS: usize = 100_000;

/// A header from a file holding its RLP, raw or as hex. It is decoded as
/// [`n42_header::N42Header`], so a head that carries gov5's
/// `mobileRegistryRoot` (element 24, `MobileAnchor` + Glamsterdam) keeps it and
/// hashes to the chain's block hash; a header without one decodes as before.
fn read_header_from_file(path: &std::path::Path) -> eyre::Result<n42_header::N42Header> {
    let bytes = fs::read(path).wrap_err("header file")?;
    let text = std::str::from_utf8(&bytes).map(str::trim).unwrap_or("");
    let rlp = if text.starts_with("0x") || text.chars().all(|c| c.is_ascii_hexdigit()) && !text.is_empty() {
        alloy_primitives::hex::decode(text).wrap_err("header hex")?
    } else {
        bytes
    };
    let mut cursor = rlp.as_slice();
    let header = <n42_header::N42Header as alloy_rlp::Decodable>::decode(&mut cursor).wrap_err("header RLP")?;
    if !cursor.is_empty() {
        bail!("header file has {} trailing bytes", cursor.len());
    }
    Ok(header)
}

/// The environment this process was exec'd with, captured first thing in
/// `main` for the profile-1 allowlist (this binary writes no variable of its
/// own and sets no `MALLOC_CONF`, so it accepts none).
static EXEC_ENV: std::sync::OnceLock<n42_qmdb_reth::profile1::ExecEnv> = std::sync::OnceLock::new();

fn main() -> eyre::Result<()> {
    let _ = EXEC_ENV.set(n42_qmdb_reth::profile1::ExecEnv::capture());
    let cli = Cli::parse();
    let runner = reth_cli_runner::CliRunner::try_default_runtime()?;
    let runtime = runner.runtime();
    match cli.command {
        Command::Init(args) => init(args, runtime),
        Command::Export(args) => export(args, runtime),
        Command::Anchor(args) => anchor(args),
    }
}

fn require_qmdb(chain: &reth_chainspec::ChainSpec) -> eyre::Result<()> {
    if state_scheme(&chain.genesis) != StateScheme::Qmdb {
        bail!("the chain does not use the QMDB state scheme; reth's own `init-state` serves it");
    }
    Ok(())
}

/// Profile 1: the forbidden process overrides refuse this command as they
/// refuse `n42` (`bin/n42/src/main.rs`), as soon as the chain is known,
/// before anything is read or opened.
fn refuse_profile1_overrides(genesis: &alloy_genesis::Genesis) -> eyre::Result<()> {
    let env = EXEC_ENV.get_or_init(n42_qmdb_reth::profile1::ExecEnv::capture);
    n42_qmdb_reth::profile1::refuse_process_overrides(genesis, env).map_err(|err| eyre::eyre!("{err}"))
}

fn init(args: InitArgs, runtime: reth_tasks::Runtime) -> eyre::Result<()> {
    let chain = args.env.chain.clone();
    refuse_profile1_overrides(&chain.genesis)?;
    require_qmdb(&chain)?;
    // AM39: refused before the datadir is opened.
    n42_qmdb_reth::profile1_digest::check_genesis_config_digest(&chain.genesis)
        .map_err(|err| eyre::eyre!("profile-1 genesis refused: {err}"))?;
    let (state_path, header_path, qmdb_path) = match &args.bundle {
        Some(dir) => (dir.join(bundle::STATE), dir.join(bundle::HEADER), dir.join(bundle::QMDB)),
        None => (
            args.state.clone().ok_or_else(|| eyre::eyre!("--state"))?,
            args.header.clone().ok_or_else(|| eyre::eyre!("--header"))?,
            args.qmdb.clone().ok_or_else(|| eyre::eyre!("--qmdb"))?,
        ),
    };
    // CP1: a bundle's headers are raw canonical RLP, never hex.
    let header = if args.bundle.is_some() { read_raw_header(&header_path)? } else { read_header_from_file(&header_path)? };
    let hash = header.hash_slow();
    let number = header.number;
    // CP1 section 7: a node tells a snapshot start from a genesis sync by its
    // stored bodies (genesis and H only), which at H = 1 look like a genesis
    // sync's first block; a snapshot that close to genesis has nothing to
    // skip, so it is refused (sync from genesis instead).
    if number < 2 {
        bail!("a snapshot at block {number} is refused: the snapshot head must be block 2 or later; sync from genesis instead");
    }
    // The bundle's `commit-qc.bin` exactly as `bundle_anchor` checked it:
    // what the validator's copy is written from.
    let mut checked_commit_qc = None;
    let _consensus_lock;
    let mut next_block = None;
    let mut manifest_counts = None;
    let (anchor, ancestors) = match &args.bundle {
        Some(dir) => {
            let CheckedBundle { anchor, ancestors, commit_qc, next_block: body, counts } = bundle_anchor(&chain, dir, &header)?;
            if args.all_members_new && body.is_none() {
                bail!(
                    "the bundle has no {}, the body of block {}: with every member new nobody can serve it; export the bundle with it",
                    bundle::NEXT_BLOCK,
                    anchor.number
                );
            }
            next_block = body;
            if let Some(consensus) = &args.consensus_datadir {
                // Not beside a validator that runs on it: the same locks.
                fs::create_dir_all(consensus).wrap_err("consensus datadir")?;
                _consensus_lock = n42_h2_consensus::dir_lock::DirLock::take(consensus)
                    .wrap_err_with(|| format!("consensus datadir {}: cannot take it, is its validator running?", consensus.display()))?;
                check_existing_committed_head_marker(&commit_qc, consensus)?;
            }
            checked_commit_qc = Some(commit_qc);
            manifest_counts = Some(counts);
            (Some(anchor), ancestors)
        }
        None => (
            anchor_for(&chain, &header, args.anchor.as_deref(), args.commit_qc.as_deref())?,
            match &args.ancestors {
                Some(path) => {
                    let mut headers = read_headers_from_file(path)?;
                    headers.sort_by_key(|h| h.number);
                    headers
                }
                None => Vec::new(),
            },
        ),
    };
    check_ancestors(&header, &ancestors, chain.genesis_hash())?;
    // The state after the head: its own header's root before deferred
    // execution, its child's past it (SYNC §5.3.1).
    let root = anchor.as_ref().map_or(header.state_root, |anchor| anchor.state_root);
    println!("head: block {number} {hash} state root {root}");

    let reader = BufReader::new(fs::File::open(&state_path).wrap_err("state file")?);
    let mut lines = reader.lines();
    let first = lines.next().ok_or_else(|| eyre::eyre!("state file is empty"))??;
    let format_2 = manifest_counts.as_ref().is_some_and(is_format_2);
    let dump_root = root_of_line(&first, format_2).wrap_err("first line must be {\"root\": ...}")?;
    if dump_root != root {
        bail!("state dump root {dump_root} is not the header's state root {root}");
    }
    if format_2 && !ends_with_newline(&state_path)? {
        bail!("{}: the last line has no newline", state_path.display());
    }
    // The dump's first line is its own word; the portable snapshot, checked
    // against the header, is what authenticates each row (audit 2026-10
    // round 3, R3-P1).
    let format = read_portable_format(&qmdb_path)?;
    // Profile 1 refuses a 0x01 snapshot; any unknown layout fails verification below.
    profile1_format(&chain.genesis, format)?;
    if let (Some(manifest), Some(dir)) = (&manifest_counts, &args.bundle) {
        check_bundle_leaves(dir, &chain, manifest)?;
    }

    // CP1: only an empty datadir. One that holds a tree is a node's, or an
    // earlier import's, and is left as it is.
    let qmdb_dir = args.env.datadir.clone().resolve_datadir(chain.chain()).data_dir().join("qmdb");
    if fs::read_dir(&qmdb_dir).is_ok_and(|mut files| files.next().is_some()) {
        bail!("{} is not empty; init needs an empty datadir (wipe it first)", qmdb_dir.display());
    }

    // Every refusal the inputs decide alone is above: only now is the datadir
    // opened, so a refused init leaves it as it was (absent, or empty) and a
    // retry with good inputs is not met by the non-empty-datadir refusal.
    // From here to the last step it is marked as under import, so whatever
    // ends the import on the way leaves nothing a node would start on.
    import_sign::begin(&qmdb_dir).wrap_err("import marker")?;
    #[cfg(test)]
    tests::at_step("begun", &qmdb_dir);
    let Environment { provider_factory, .. } =
        args.env.init::<N42Node>(AccessRights::RW, runtime)?;
    #[cfg(test)]
    tests::at_step("genesis", &qmdb_dir);

    // The chain up to the head: dummy headers below it, the head itself, and
    // every stage checkpointed there.
    {
        let provider_rw = provider_factory.database_provider_rw()?;
        let last = provider_rw.last_block_number()?;
        // CP1: only an empty datadir; one already at the head is refused too.
        if last != 0 {
            // Nothing was written: the datadir stays as it was found.
            fs::remove_file(qmdb_dir.join(import_sign::SIGN_FILE)).wrap_err("import marker")?;
            bail!("the datadir is at block {last}; init needs an empty datadir (wipe it first)");
        }
        if number > 0 {
            // The head is stored as read, registry root included; the dummy
            // headers below it are Ethereum's and carry none.
            setup_with_ancestors(&provider_rw, SealedHeader::new(header, hash), &ancestors)?;
            provider_factory.static_file_provider().commit()?;
            // CP1: a bundle's pivot is committed and its execution certified
            // by the anchor CommitQC on a successor; it is this datadir's
            // whole chain, so it is safe and finalized from the first start.
            if args.bundle.is_some() {
                save_certified_pivot(&provider_rw, number)?;
            }
        }
        provider_rw.commit()?;
    }
    #[cfg(test)]
    tests::at_step("head", &qmdb_dir);

    // The state. reth 2.5's storage keeps state hashed, with the changesets in
    // static files and the history indices in RocksDB; the plain tables are
    // not used. This is reth's own `init-state` path (`dump_state_v2`) with
    // the Merkle root check left out.
    {
        let settings = provider_factory.database_provider_rw()?.cached_storage_settings();
        if !settings.storage_v2 {
            bail!("the datadir uses reth's legacy storage layout; only the current layout is supported");
        }
    }
    // A 0x03 snapshot carries dead slots as tombstones (leaf hash only),
    // which only the file mode holds; the node keeps that mode at start
    // (`QmdbNodeState::new` reads the checkpoint it leaves).
    // Profile 1 only: elsewhere the mode stays `N42_QMDB_ENTRY_FILE`'s, as before.
    let file_mode = if n42_qmdb_reth::profile1::is_profile1(&chain.genesis) {
        format == Some(PortableFormat::V2)
    } else {
        #[cfg(test)]
        if let Some(mode) = tests::FILE_MODE.get() {
            mode
        } else {
            n42_env::flag("N42_QMDB_ENTRY_FILE", false)
        }
        #[cfg(not(test))]
        n42_env::flag("N42_QMDB_ENTRY_FILE", false)
    };
    let qmdb = QmdbNodeState::new_with_entry_file(chain.inner().clone(), qmdb_dir.clone(), file_mode);
    if file_mode {
        // CP1: the snapshot is streamed into the entry file and the dump
        // checked against it, neither held whole. A refusal removes what
        // the QMDB side wrote and leaves a marker; without a checkpoint the
        // node refuses this datadir anyway.
        if let Err(err) =
            init_streamed(&provider_factory, &qmdb, &qmdb_path, &chain, (number, hash), root, lines, manifest_counts.as_ref())
        {
            refuse_datadir(&qmdb, &err);
            return Err(err);
        }
    } else {
        // As the streamed path: a refusal leaves no forest and its reason.
        if let Err(err) =
            init_heap(&provider_factory, &qmdb, &qmdb_path, &chain, (number, hash), root, lines, manifest_counts.as_ref())
        {
            refuse_datadir(&qmdb, &err);
            return Err(err);
        }
    }
    if let Some(anchor) = anchor {
        let mut rlp = Vec::new();
        alloy_rlp::Encodable::encode(&anchor, &mut rlp);
        let path = n42::snapshot_anchor::anchor_path(&qmdb_dir);
        import_sign::write_synced(&path, &rlp).wrap_err("anchor file")?;
        println!("anchor: block {} {} -> {}", anchor.number, anchor.hash_slow(), path.display());
    }
    if let (Some(bytes), Some(consensus)) = (&checked_commit_qc, &args.consensus_datadir) {
        // Before the anchor: a stop in between leaves a file that nothing reads.
        match &next_block {
            Some(body) => write_consensus_file(CONSENSUS_NEXT_BLOCK_FILE, body, consensus)?,
            // One of an earlier import is not this bundle's.
            None => remove_consensus_file(CONSENSUS_NEXT_BLOCK_FILE, consensus)?,
        }
        write_consensus_file(CONSENSUS_ANCHOR_FILE, bytes, consensus)?;
        write_committed_head_marker(bytes, consensus)?;
    }
    #[cfg(test)]
    tests::at_step("anchored", &qmdb_dir);
    import_sign::finish(&qmdb_dir, (number, hash)).wrap_err("import marker")?;
    println!("QMDB forest restored at block {number}; the node can start");
    Ok(())
}

/// Stores `pivot` as the execution layer's safe and finalized block, which
/// reth restores at start (`BlockchainProvider::with_latest`): without it a
/// bundle-started node serves the `safe` and `finalized` tags as genesis
/// until the first block certified after the start. Later forkchoices only
/// move them up: every block the driver certifies or finalizes after the
/// start is above the pivot, and a forkchoice with zero tags leaves them.
fn save_certified_pivot<P: ChainStateBlockWriter>(provider_rw: &P, pivot: u64) -> eyre::Result<()> {
    provider_rw.save_safe_block_number(pivot)?;
    provider_rw.save_finalized_block_number(pivot)?;
    Ok(())
}

/// The validator's copy of the bundle's anchor (`commit-qc.bin`, checked by
/// [`bundle_anchor`]); the name `n42_h2_node::cp1_anchor::ANCHOR_QC_FILE`
/// reads.
const CONSENSUS_ANCHOR_FILE: &str = "cp1-anchor-qc.bin";

/// The validator's copy of the bundle's `next-block.rlp`; the name
/// `n42_h2_node::first_start::NEXT_BLOCK_FILE` reads.
const CONSENSUS_NEXT_BLOCK_FILE: &str = "cp1-next-block.rlp";

/// Writes checked bytes of the bundle into the validator's consensus datadir
/// as `name`: whole and fsynced before it is named, and the rename made
/// durable by an fsync of the directory.
fn write_consensus_file(name: &str, bytes: &[u8], consensus: &std::path::Path) -> eyre::Result<()> {
    fs::create_dir_all(consensus).wrap_err("consensus datadir")?;
    let path = consensus.join(name);
    let tmp = consensus.join(format!("{name}.tmp"));
    {
        use std::io::Write as _;
        let mut file = fs::File::create(&tmp).wrap_err_with(|| tmp.display().to_string())?;
        file.write_all(bytes)?;
        file.sync_all()?;
    }
    fs::rename(&tmp, &path).wrap_err_with(|| path.display().to_string())?;
    fs::File::open(consensus).and_then(|dir| dir.sync_all()).wrap_err("consensus datadir fsync")?;
    for line in written_lines(name, &path, bytes.len()) {
        println!("{line}");
    }
    Ok(())
}

/// What is printed of a file written there. The anchor has a line of its own, which
/// scripts search for.
fn written_lines(name: &str, path: &std::path::Path, len: usize) -> Vec<String> {
    let anchor = (name == CONSENSUS_ANCHOR_FILE).then(|| format!("consensus anchor: {} ({len} bytes)", path.display()));
    anchor.into_iter().chain([format!("consensus datadir: {} ({len} bytes)", path.display())]).collect()
}

/// Removes `name` from the consensus datadir, durably; nothing when it is not
/// there.
fn remove_consensus_file(name: &str, consensus: &std::path::Path) -> eyre::Result<()> {
    let path = consensus.join(name);
    match fs::remove_file(&path) {
        Ok(()) => fs::File::open(consensus).and_then(|dir| dir.sync_all()).wrap_err("consensus datadir fsync"),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err).wrap_err_with(|| path.display().to_string()),
    }
}

/// Refuses, before anything is written, a consensus datadir whose
/// committed-head marker names a block that is neither the bundle anchor's
/// block nor one of its ancestors in the anchor's headers: a marker higher
/// than the anchor, or on another chain, or unreadable. Overwriting it would
/// move this validator's committed head back or sideways; the operator
/// removes it deliberately if the bundle is meant to replace it.
fn check_existing_committed_head_marker(bytes: &[u8], consensus: &std::path::Path) -> eyre::Result<()> {
    let path = n42_h2_consensus::committed_head_marker::marker_path(consensus);
    let existing = match n42_h2_consensus::committed_head_marker::read(&path) {
        Ok(None) => return Ok(()),
        Ok(Some(marker)) => marker,
        Err(err) => bail!(
            "{}: an existing committed-head marker is unreadable ({err}); refusing to overwrite it (remove it only if this bundle is meant to replace the validator's committed head)",
            path.display()
        ),
    };
    let (qc, descending) = bundle::decode_commit_qc_payload(bytes)?;
    let anchor = n42_h2_wire::h2_wire::decode_h2_qc(&qc).map_err(|e| eyre::eyre!("CommitQC: {e}"))?.block_hash;
    let anchor_height = descending.iter().find(|h| h.hash_slow() == anchor).map(|h| h.number);
    let ancestor = existing.hash == anchor
        || descending.iter().any(|h| h.hash_slow() == existing.hash && anchor_height.is_some_and(|top| h.number <= top));
    if !ancestor {
        bail!(
            "{}: the validator's committed head is block {} (height {:?}), which is not the bundle anchor {anchor} (height {anchor_height:?}) or one of its ancestors in the anchor's headers -- higher than the anchor or on another chain; refusing to overwrite it (remove it only if this bundle is meant to replace the validator's committed head)",
            path.display(),
            existing.hash,
            existing.height
        );
    }
    Ok(())
}

/// Writes the validator's committed-head marker
/// (`n42_h2_consensus::committed_head_marker`) from the bundle's anchor
/// `CommitQC`, which [`bundle_anchor`] verified in full on the commit domain
/// against the genesis set (the check the validator repeats at start): the
/// block it certifies, its height from the anchor's hash-linked headers, the
/// QC. One of the marker's two writers (the other is the validator's commit
/// step); tmp file, fsync, rename, directory fsync.
fn write_committed_head_marker(bytes: &[u8], consensus: &std::path::Path) -> eyre::Result<()> {
    let (qc, descending) = bundle::decode_commit_qc_payload(bytes)?;
    let wire = n42_h2_wire::h2_wire::decode_h2_qc(&qc).map_err(|e| eyre::eyre!("CommitQC: {e}"))?;
    let height = descending.iter().find(|h| h.hash_slow() == wire.block_hash).map(|h| h.number);
    let marker = n42_h2_consensus::committed_head_marker::Marker { hash: wire.block_hash, height, qc };
    let path = n42_h2_consensus::committed_head_marker::marker_path(consensus);
    n42_h2_consensus::committed_head_marker::write(&path, &marker).wrap_err("committed-head marker")?;
    println!("committed head: {} (block {:?} {})", path.display(), height, wire.block_hash);
    Ok(())
}

/// The portable layout on this chain: on profile 1 only `0x03` (P5 removes
/// `0x01`, `MIXED_PRODUCTION_STANDARD_V1_RC` §3), so an unset format is V2 and
/// V1 is refused; elsewhere `format` as given.
fn profile1_format(genesis: &alloy_genesis::Genesis, format: Option<PortableFormat>) -> eyre::Result<Option<PortableFormat>> {
    let profile1 = n42_qmdb_reth::profile1::profile1(genesis).map_err(|e| eyre::eyre!("{e}"))?.is_some();
    match (profile1, format) {
        (true, Some(PortableFormat::V1)) => bail!("profile 1 has no portable 0x01 snapshot (P5); use the 0x03 layout (v2)"),
        (true, _) => Ok(Some(PortableFormat::V2)),
        (false, format) => Ok(format),
    }
}

/// The layout a portable snapshot file is in, by its first eight bytes;
/// `None` for a file too short or of another layout.
fn read_portable_format(path: &std::path::Path) -> eyre::Result<Option<PortableFormat>> {
    let mut magic = [0_u8; 8];
    let mut file = fs::File::open(path).wrap_err("portable snapshot")?;
    match std::io::Read::read_exact(&mut file, &mut magic) {
        Ok(()) => Ok(PortableFormat::of_magic(&magic)),
        Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => Ok(None),
        Err(err) => Err(err).wrap_err("portable snapshot"),
    }
}

/// Read buffer of the streamed snapshot.
const STREAM_BUFFER: usize = 8 << 20;

/// Where a refused `init` leaves its reason, in the QMDB directory.
const REFUSED_MARKER: &str = import_sign::REFUSED_FILE;

/// The CP1 import: the portable snapshot streamed once, straight into the
/// node's entry file, its root recomputed and compared with the header's;
/// the dump then streamed against that tree and written; the forest filed.
/// Peak memory is a twig's leaf tree, the upper roots, the key index and
/// the entry store's per-slot offsets and bits (what the node holds for the
/// same state) and reth's write buffers, never either file.
#[allow(clippy::too_many_arguments)]
fn init_streamed<PF>(
    provider_factory: &PF,
    qmdb: &QmdbNodeState,
    qmdb_path: &std::path::Path,
    chain: &n42_header::N42ChainSpec,
    head: (u64, B256),
    root: B256,
    lines: impl Iterator<Item = std::io::Result<String>>,
    manifest_counts: Option<&ManifestCounts>,
) -> eyre::Result<()>
where
    PF: DatabaseProviderFactory<
        ProviderRW: StaticFileProviderFactory
                        + DBProvider<Tx: DbTxMut>
                        + StorageSettingsCache
                        + RocksDBProviderFactory
                        + reth_provider::NodePrimitivesProvider,
    >,
{
    let strict = manifest_counts.is_some_and(is_format_2);
    let entry_path = qmdb.entry_file_path();
    if let Some(dir) = entry_path.parent() {
        fs::create_dir_all(dir).wrap_err("QMDB directory")?;
    }
    let started = std::time::Instant::now();
    let reader = BufReader::with_capacity(STREAM_BUFFER, fs::File::open(qmdb_path).wrap_err("portable snapshot")?);
    let mut retained_empty = 0_u64;
    let import = import_portable_stream(reader, chain.chain().id(), &chain.genesis_hash().0, Some(&entry_path), |_, value| {
        retained_empty += u64::from(value == EMPTY_ACCOUNT_LEAF);
    })
    .map_err(|e| eyre::eyre!("portable snapshot: {e}"))?;
    let verified = &import.verification;
    let at = (verified.block_number, B256::from(verified.block_hash));
    if at != head {
        bail!("the portable snapshot is at block {} {}, the header at {} {}", at.0, at.1, head.0, head.1);
    }
    if B256::from(verified.root) != root {
        bail!("the portable snapshot's root {} is not the header's state root {root}", B256::from(verified.root));
    }
    println!(
        "portable snapshot ({}): {} slots, {} live, {} tombstone records, {} twigs ({} whole dead), root {root} in {:.1}s; at most {} leaf tree(s) held",
        verified.format,
        verified.next_slot,
        verified.live_count,
        verified.tombstones,
        import.stats.twigs,
        import.stats.dead_twigs,
        started.elapsed().as_secs_f64(),
        import.stats.peak_twigs_with_nodes,
    );
    let tree = import.tree;
    // Again on the tree itself, before a row of the state is written.
    check_append_position(manifest_counts, tree.next_slot())?;
    print_append_position(manifest_counts, tree.next_slot());
    let mut check = DumpCheck::new(&tree, retained_empty);
    let (accounts, slots) = write_state_v2(provider_factory, head.0, lines, strict, |address, account| check.row(address, account))?;
    let empty = check.finish()?;
    println!("state: {accounts} accounts, {slots} slots, every one a leaf of the snapshot");
    empty.print();
    if let Some(manifest) = manifest_counts {
        check_manifest_counts(
            manifest,
            InitCounts::new(accounts, slots, tree.len() as u64, empty),
        )?;
    }
    let next_slot = tree.next_slot();
    #[cfg(test)]
    tests::at_step("state", &entry_path.with_file_name(""));
    qmdb.initialize_from_imported_tree(tree, head, root)?;
    check_reloaded(qmdb, head, root, next_slot)
}

/// [`init_streamed`] with the snapshot and its tree held whole, for the
/// storage mode without an entry file.
#[allow(clippy::too_many_arguments)]
fn init_heap<PF>(
    provider_factory: &PF,
    qmdb: &QmdbNodeState,
    qmdb_path: &std::path::Path,
    chain: &n42_header::N42ChainSpec,
    head: (u64, B256),
    root: B256,
    lines: impl Iterator<Item = std::io::Result<String>>,
    manifest_counts: Option<&ManifestCounts>,
) -> eyre::Result<()>
where
    PF: DatabaseProviderFactory<
        ProviderRW: StaticFileProviderFactory
                        + DBProvider<Tx: DbTxMut>
                        + StorageSettingsCache
                        + RocksDBProviderFactory
                        + reth_provider::NodePrimitivesProvider,
    >,
{
    let strict = manifest_counts.is_some_and(is_format_2);
    let portable = fs::read(qmdb_path).wrap_err("portable snapshot")?;
    let tree = authenticated_tree(&portable, chain, head, root)?;
    check_append_position(manifest_counts, tree.next_slot())?;
    print_append_position(manifest_counts, tree.next_slot());
    let mut check = DumpCheck::new(&tree, retained_empty_accounts(&tree));
    let (accounts, slots) = write_state_v2(provider_factory, head.0, lines, strict, |address, account| check.row(address, account))?;
    let empty = check.finish()?;
    let (live, next_slot) = (tree.len() as u64, tree.next_slot());
    drop(tree);
    println!("state: {accounts} accounts, {slots} slots, every one a leaf of the snapshot");
    empty.print();
    if let Some(manifest) = manifest_counts {
        check_manifest_counts(manifest, InitCounts::new(accounts, slots, live, empty))?;
    }
    // The forest, from the portable snapshot, checked against the header.
    qmdb.initialize_from_portable(&portable, chain.chain().id(), chain.genesis_hash(), head, root)?;
    check_reloaded(qmdb, head, root, next_slot)
}

/// After a refused streamed import: the QMDB files it wrote are removed (so
/// nothing usable is left) and the reason is left beside them.
fn refuse_datadir(qmdb: &QmdbNodeState, err: &eyre::Report) {
    let entry_path = qmdb.entry_file_path();
    if let Err(remove) = remove_entry_files(&entry_path) {
        eprintln!("could not remove {}: {remove}", entry_path.display());
    }
    let _ = fs::remove_file(qmdb.ckpt_path());
    let _ = fs::remove_file(qmdb.snapshot_path());
    if let Some(dir) = entry_path.parent() {
        // A heap-mode refusal may come before the QMDB directory exists.
        let _ = fs::create_dir_all(dir);
        let marker = dir.join(REFUSED_MARKER);
        let text = format!("n42-init-snapshot init refused this datadir: {err:#}\n{}\n", import_sign::WAY_OUT);
        if fs::write(&marker, text).is_ok() {
            eprintln!("init refused; the reason is in {}", marker.display());
        }
    }
}

/// Header RLPs from a file: one hex string per line, or raw RLP items back
/// to back.
fn read_headers_from_file(path: &std::path::Path) -> eyre::Result<Vec<n42_header::N42Header>> {
    let bytes = fs::read(path).wrap_err_with(|| format!("{}", path.display()))?;
    let text = std::str::from_utf8(&bytes).ok().filter(|text| {
        let t = text.trim();
        !t.is_empty() && t.split_whitespace().all(|w| w.trim_start_matches("0x").chars().all(|c| c.is_ascii_hexdigit()))
    });
    let blobs: Vec<Vec<u8>> = match text {
        Some(text) => text
            .split_whitespace()
            .map(|w| alloy_primitives::hex::decode(w).wrap_err("header hex"))
            .collect::<eyre::Result<_>>()?,
        None => vec![bytes],
    };
    let mut headers = Vec::new();
    for blob in blobs {
        let mut cursor = blob.as_slice();
        while !cursor.is_empty() {
            headers.push(<n42_header::N42Header as alloy_rlp::Decodable>::decode(&mut cursor).wrap_err("header RLP")?);
        }
    }
    Ok(headers)
}

/// A file holding bytes, raw or as hex.
fn read_bytes_or_hex(path: &std::path::Path) -> eyre::Result<Vec<u8>> {
    let bytes = fs::read(path).wrap_err_with(|| format!("{}", path.display()))?;
    match std::str::from_utf8(&bytes).map(str::trim) {
        Ok(text) if !text.is_empty() && text.trim_start_matches("0x").chars().all(|c| c.is_ascii_hexdigit()) => {
            Ok(alloy_primitives::hex::decode(text)?)
        }
        _ => Ok(bytes),
    }
}

/// The anchor of a bundle (`dir`) at `header`: the manifest (format, chain,
/// genesis, sha256 of every file, pivot, and the root and anchor fields
/// against the headers and the QC), `commit-qc.bin`'s headers linking
/// from the QC's block down (to genesis when they reach block 1) and holding
/// header P and `next-header.rlp` as P+1, and [`check_anchor_chain`] on
/// P+1.. with the payload's QC, and block P+1 where the bundle has it.
fn bundle_anchor(
    chain: &n42_header::N42ChainSpec,
    dir: &std::path::Path,
    header: &n42_header::N42Header,
) -> eyre::Result<CheckedBundle> {
    let genesis = chain.genesis();
    if !reth_chainspec::qmdb::deferred_execution_active_at(genesis, header.timestamp)
        || reth_chainspec::qmdb::deferred_execution_depth_at(genesis, header.timestamp) != 1
    {
        bail!("a snapshot bundle is for a chain under deferred execution at depth 1");
    }
    let profile1 = n42_qmdb_reth::profile1::is_profile1(genesis);
    let mut manifest = bundle::check_manifest(dir, chain.chain().id(), chain.genesis_hash(), profile1)?;
    let hash = header.hash_slow();
    if (manifest.pivot_number, manifest.pivot_hash) != (header.number, hash) {
        bail!("bundle manifest pivot {} {} is not header {} {hash}", manifest.pivot_number, manifest.pivot_hash, header.number);
    }
    let next = read_raw_header(&dir.join(bundle::NEXT_HEADER))?;
    let commit_qc_bytes = fs::read(dir.join(bundle::COMMIT_QC))?;
    let (qc, descending) = bundle::decode_commit_qc_payload(&commit_qc_bytes)?;
    bundle::check_descending_links(&descending, chain.genesis_hash())?;
    let (top, bottom) = (descending.first().map(|h| h.number), descending.last().map(|h| h.number));
    if descending.iter().find(|h| h.number == header.number + 1) != Some(&next) {
        bail!("commit-qc.bin does not hold next-header.rlp as block {}", header.number + 1);
    }
    if descending.iter().any(|h| h.number == header.number && h != header) {
        bail!("commit-qc.bin's block {} is not the bundle's header", header.number);
    }
    let mut ancestors: Vec<_> = descending.iter().filter(|h| h.number < header.number).cloned().collect();
    ancestors.reverse();
    let mut anchors: Vec<_> = descending.into_iter().filter(|h| h.number > header.number).collect();
    anchors.reverse();
    let rules = n42_engine_types::hotstuff_consensus::chain_header_rules(chain);
    let named = check_anchor_chain(&rules, (header.number, hash), &anchors, Some(&qc))?;
    check_bundle_window(header.number, named, top, bottom, manifest.anchor_lowest_header)?;
    let certified = n42_h2_wire::h2_wire::decode_h2_qc(&qc).map_err(|e| eyre::eyre!("CommitQC: {e}"))?;
    bundle::check_field("anchor_block_number", manifest.anchor_block_number, named)?;
    bundle::check_field("anchor_block_hash", manifest.anchor_block_hash, certified.block_hash)?;
    bundle::check_field("anchor_qc_view", manifest.anchor_qc_view, certified.view)?;
    bundle::check_field("post_state_root", manifest.post_state_root, next.state_root)?;
    if manifest.is_format_2() {
        bundle::read_block(dir, bundle::BLOCK, hash, profile1)?;
    }
    let next_block = bundle::next_block(dir, &manifest, next.hash_slow(), profile1)?;
    if let Some(line) = bundle::unchecked_parts(dir, &manifest) {
        println!("{line}");
    }
    println!("bundle: pivot {} certified by a CommitQC on block {named}", header.number);
    if next_block.is_some() {
        println!("bundle: block {} is in it", next.number);
    }
    // Beside the counts, the name that says how the dump is read.
    manifest.extra.insert("format".to_owned(), manifest.format.into());
    Ok(CheckedBundle { anchor: next, ancestors, commit_qc: commit_qc_bytes, next_block, counts: manifest.extra })
}

/// What [`bundle_anchor`] checked. The validator's copies are written from
/// these bytes, never from a second read.
#[derive(Debug)]
struct CheckedBundle {
    /// Header P+1.
    anchor: n42_header::N42Header,
    /// The headers below P, lowest first.
    ancestors: Vec<n42_header::N42Header>,
    /// `commit-qc.bin`.
    commit_qc: Vec<u8>,
    /// `next-block.rlp`.
    next_block: Option<Vec<u8>>,
    /// The manifest's counters.
    counts: ManifestCounts,
}

/// A bundle manifest's descriptive fields (`Manifest::extra`) and its `format`.
type ManifestCounts = std::collections::BTreeMap<String, serde_json::Value>;

/// What `init` counted, under the manifest's names for it (gov5's
/// exporter and `anchor` write the first three on every bundle; gov5
/// `docs/REPLAY_V2_PROFILE1.md` "Empty-account counters in bundle.json").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct InitCounts {
    /// Dump rows written.
    accounts: u64,
    /// Storage slots written.
    storage_slots: u64,
    /// The snapshot's live leaves.
    qmdb_live_leaves: u64,
    /// Rows that are empty accounts (leaf `[0]`).
    empty_accounts: u64,
    /// Those of them with storage.
    empty_accounts_with_storage: u64,
    /// Live empty-account leaves without a row (0 once init got this far).
    retained_empty: u64,
}

impl InitCounts {
    const fn new(accounts: u64, storage_slots: u64, qmdb_live_leaves: u64, empty: EmptyLeaves) -> Self {
        Self {
            accounts,
            storage_slots,
            qmdb_live_leaves,
            empty_accounts: empty.rows,
            empty_accounts_with_storage: empty.rows_with_storage,
            retained_empty: empty.retained - empty.rows,
        }
    }
}

/// A count of a bundle manifest, `None` when absent; one that is present
/// but not a count is refused.
fn manifest_count(manifest: &ManifestCounts, key: &str) -> eyre::Result<Option<u64>> {
    match manifest.get(key) {
        None => Ok(None),
        Some(value) => value.as_u64().map(Some).ok_or_else(|| eyre::eyre!("bundle manifest: {key} is {value}, not a count")),
    }
}

/// Compares `counts` with a bundle manifest's. `accounts`, `storage_slots`
/// and `qmdb_live_leaves` must be present and equal. When the manifest says
/// `empty_counts_complete: true` it must also carry `empty_accounts`,
/// `empty_accounts_with_storage` and `retained_empty`, each equal to
/// `init`'s; without the flag (or with it false) the exporter did not count
/// them, and that is said.
fn check_manifest_counts(manifest: &ManifestCounts, counts: InitCounts) -> eyre::Result<()> {
    let compare = |key: &str, ours: u64, required: &str| -> eyre::Result<()> {
        let Some(theirs) = manifest_count(manifest, key)? else {
            bail!("bundle manifest: no {key:?}; {required}");
        };
        bundle::check_field(key, theirs, ours)
    };
    compare("accounts", counts.accounts, "every bundle carries it")?;
    compare("storage_slots", counts.storage_slots, "every bundle carries it")?;
    compare("qmdb_live_leaves", counts.qmdb_live_leaves, "every bundle carries it")?;
    let complete = match manifest.get("empty_counts_complete") {
        None => false,
        Some(value) => value
            .as_bool()
            .ok_or_else(|| eyre::eyre!("bundle manifest: empty_counts_complete is {value}, not a boolean"))?,
    };
    if !complete {
        println!("retained empty accounts: not counted by the exporter");
        return Ok(());
    }
    let required = "empty_counts_complete requires it";
    compare("empty_accounts", counts.empty_accounts, required)?;
    compare("empty_accounts_with_storage", counts.empty_accounts_with_storage, required)?;
    compare("retained_empty", counts.retained_empty, required)?;
    println!(
        "bundle manifest: counts match ({} empty accounts, {} with storage, {} retained)",
        counts.empty_accounts, counts.empty_accounts_with_storage, counts.retained_empty
    );
    Ok(())
}

/// The manifest's name for the snapshot's append position.
const NEXT_SLOT: &str = "qmdb_next_slot";

/// Reads the snapshot of the bundle in `dir` through, writing nothing, and
/// compares the append position its records come to with the manifest's, and
/// under [`bundle::FORMAT_2`] the codes its live accounts name with
/// `codes.bin`: a refusal leaves no datadir behind.
fn check_bundle_leaves(dir: &std::path::Path, chain: &n42_header::N42ChainSpec, manifest: &ManifestCounts) -> eyre::Result<()> {
    let open = |name: &str| fs::File::open(dir.join(name)).wrap_err_with(|| name.to_owned());
    let reader = BufReader::with_capacity(STREAM_BUFFER, open(bundle::QMDB)?);
    let mut codes = std::collections::BTreeSet::new();
    let verified = verify_portable_stream_with(reader, chain.chain().id(), &chain.genesis_hash().0, |_, value| {
        codes.extend(bundle::code_hash_of_leaf(value));
    })
    .map_err(|e| eyre::eyre!("portable snapshot: {e}"))?;
    check_append_position(Some(manifest), verified.next_slot)?;
    if is_format_2(manifest) {
        let file = open(bundle::CODES)?;
        let bytes = file.metadata()?.len();
        bundle::check_codes(BufReader::new(file), bytes, &codes)?;
        println!("{}: {} codes, exactly those the live accounts name", bundle::CODES, codes.len());
    }
    Ok(())
}

/// Loads the QMDB just written back from disk, compares its root and append
/// position with what was imported, and says so.
fn check_reloaded(qmdb: &QmdbNodeState, head: (u64, B256), root: B256, next_slot: u64) -> eyre::Result<()> {
    #[cfg(test)]
    tests::at_step("written", &qmdb.entry_file_path().with_file_name(""));
    let started = std::time::Instant::now();
    qmdb.check_import(head, root, next_slot)?;
    println!(
        "loaded again from disk: root {root}, append position {next_slot}, as imported ({:.1}s)",
        started.elapsed().as_secs_f64()
    );
    Ok(())
}

/// The snapshot's append position (the slot the next write takes) must be
/// the bundle manifest's `qmdb_next_slot`, which every bundle carries.
/// Without a bundle there is nothing to compare it with.
fn check_append_position(manifest: Option<&ManifestCounts>, position: u64) -> eyre::Result<()> {
    let Some(manifest) = manifest else { return Ok(()) };
    let Some(theirs) = manifest.get(NEXT_SLOT) else {
        bail!("bundle manifest: no {NEXT_SLOT:?}, which every bundle carries; the snapshot's append position is {position}");
    };
    bundle::check_field(NEXT_SLOT, theirs, &position.into())
}

/// Says the append position of the tree `init` built, and whether anything
/// confirmed it ([`check_append_position`] did, with a bundle).
fn print_append_position(manifest: Option<&ManifestCounts>, position: u64) {
    match manifest {
        Some(_) => println!("append position: {position}, as the bundle manifest says"),
        None => println!("append position: {position}; no bundle manifest, so nothing to compare it with"),
    }
}

/// The headers below and at a bundle's pivot that `BLOCKHASH` can read.
const BLOCKHASH_WINDOW: u64 = 256;

/// CP1's shape of a bundle at pivot `pivot` whose `CommitQC` names block
/// `named`, with `commit-qc.bin`'s headers running from `top` down to
/// `bottom`: the QC names exactly P+1 (the three clients' rule since
/// 2026-12-22; an anchor further ahead is refused), the headers start at its
/// block, and they end at exactly max(P-255, 1), the 256 headers `BLOCKHASH`
/// reads (as the manifest says), no shorter and no further.
fn check_bundle_window(pivot: u64, named: u64, top: Option<u64>, bottom: Option<u64>, manifest_lowest: u64) -> eyre::Result<()> {
    if Some(named) != pivot.checked_add(1) {
        bail!(
            "the CommitQC names block {named}; a bundle at pivot {pivot} needs its anchor on exactly P+1 = {}",
            pivot.saturating_add(1)
        );
    }
    if top != Some(named) {
        bail!("commit-qc.bin's headers start at block {top:?}, not at the CommitQC's block {named}");
    }
    let lowest = pivot.saturating_sub(BLOCKHASH_WINDOW - 1).max(1);
    if bottom != Some(lowest) {
        bail!("commit-qc.bin's headers end at block {bottom:?}; a bundle at {pivot} carries them down to exactly {lowest}");
    }
    bundle::check_field("anchor_lowest_header", manifest_lowest, lowest)
}

/// A bundle's header file (CP1): one header as raw canonical RLP, nothing
/// else -- no hex, no trailing bytes, no encoding the header does not
/// re-encode to.
fn read_raw_header(path: &std::path::Path) -> eyre::Result<n42_header::N42Header> {
    let bytes = fs::read(path).wrap_err_with(|| format!("{}", path.display()))?;
    let text = bytes.strip_prefix(b"0x").unwrap_or(&bytes);
    if !text.is_empty() && text.iter().all(|b| b.is_ascii_hexdigit() || b.is_ascii_whitespace()) {
        bail!("{}: a bundle header is raw RLP, not hex", path.display());
    }
    let mut cursor = bytes.as_slice();
    let header = <n42_header::N42Header as alloy_rlp::Decodable>::decode(&mut cursor)
        .wrap_err_with(|| format!("{}: header RLP", path.display()))?;
    if !cursor.is_empty() {
        bail!("{}: {} trailing bytes after the header", path.display(), cursor.len());
    }
    bundle::check_canonical(&header, &bytes).wrap_err_with(|| format!("{}", path.display()))?;
    Ok(header)
}

/// Checks that `ancestors` (ascending) are the headers right below `header`:
/// contiguous, ending at its parent, linked, and extending the genesis when
/// they reach block 1. They reach down to max(P-255, 1) at least: `BLOCKHASH`
/// reads every one of them in the blocks after the head, and one that is not
/// there stops the node at the first block that asks for it.
fn check_ancestors(header: &n42_header::N42Header, ancestors: &[n42_header::N42Header], genesis_hash: B256) -> eyre::Result<()> {
    let mut child = (header.number, header.parent_hash);
    for ancestor in ancestors.iter().rev() {
        if ancestor.number + 1 != child.0 || ancestor.hash_slow() != child.1 {
            bail!("ancestor header {} is not the parent of block {}", ancestor.number, child.0);
        }
        child = (ancestor.number, ancestor.parent_hash);
    }
    if !ancestors.is_empty() && child.0 == 1 && child.1 != genesis_hash {
        bail!("ancestor header 1 does not extend the genesis {genesis_hash}");
    }
    let needed = header.number.saturating_sub(BLOCKHASH_WINDOW - 1).max(1);
    if header.number > needed && ancestors.first().is_none_or(|h| h.number > needed) {
        bail!(
            "a snapshot at block {} needs every header from block {needed} to its parent ({} headers), {} given (--ancestors, or a bundle's commit-qc.bin)",
            header.number,
            header.number - needed,
            ancestors.len()
        );
    }
    Ok(())
}

/// reth's `setup_without_evm` with real headers: blocks 1..P-1 empty in
/// every segment, but the headers `ancestors` (contiguous, ending at P-1)
/// stored with their own hashes, so `BLOCKHASH` over them reads what a full
/// node reads; dummy headers (zero hash) only below them. Then the head and
/// the stage checkpoints, as upstream does.
fn setup_with_ancestors<Provider>(
    provider_rw: &Provider,
    head: SealedHeader<n42_header::N42Header>,
    ancestors: &[n42_header::N42Header],
) -> eyre::Result<()>
where
    Provider: StaticFileProviderFactory<Primitives = n42_tx_types::N42Primitives>
        + DBProvider<Tx: DbTxMut>
        + reth_provider::StageCheckpointWriter
        + reth_provider::BlockWriter<Block = n42_tx_types::Block>,
{
    let sf = provider_rw.static_file_provider();
    let last = head.number - 1;
    for segment in [StaticFileSegment::Transactions, StaticFileSegment::Receipts, StaticFileSegment::TransactionSenders] {
        if sf.get_highest_static_file_block(segment).is_none() {
            continue;
        }
        let mut writer = sf.latest_writer(segment)?;
        for number in 1..=last {
            writer.increment_block(number)?;
        }
    }
    {
        let lowest = ancestors.first().map_or(head.number, |h| h.number);
        let mut writer = sf.latest_writer(StaticFileSegment::Headers)?;
        for number in 1..lowest {
            writer.append_header(&n42_header::N42Header::from(Header { number, ..Default::default() }), &B256::ZERO)?;
        }
        for ancestor in ancestors {
            writer.append_header(ancestor, &ancestor.hash_slow())?;
        }
    }
    // The hash -> number index, so the ancestors are found by hash too
    // (RPC, block_by_hash lookups); the dummies below stay unindexed.
    for ancestor in ancestors {
        provider_rw.tx_ref().put::<tables::HeaderNumbers>(ancestor.hash_slow(), ancestor.number)?;
    }
    let block = reth_primitives_traits::SealedBlock::<n42_tx_types::Block>::from_sealed_parts(head.clone(), Default::default())
        .try_recover()
        .map_err(|e| eyre::eyre!("{e}"))?;
    provider_rw.insert_block(&block)?;
    sf.latest_writer(StaticFileSegment::Receipts)?.increment_block(head.number)?;
    for stage in reth_stages_types::StageId::ALL {
        provider_rw.save_stage_checkpoint(stage, reth_stages_types::StageCheckpoint::new(head.number))?;
    }
    Ok(())
}

/// The anchor a snapshot at `header` needs: `None` before deferred execution
/// (the head's own header certifies its state), the head's child at depth 1,
/// once [`check_anchor_chain`] holds. A depth-2 chain is refused, as is a
/// missing anchor.
fn anchor_for(
    chain: &n42_header::N42ChainSpec,
    header: &n42_header::N42Header,
    anchor: Option<&std::path::Path>,
    commit_qc: Option<&std::path::Path>,
) -> eyre::Result<Option<n42_header::N42Header>> {
    let genesis = chain.genesis();
    if !reth_chainspec::qmdb::deferred_execution_active_at(genesis, header.timestamp) {
        if anchor.is_some() || commit_qc.is_some() {
            bail!("--anchor is for a chain under deferred execution; at block {} this one is not", header.number);
        }
        return Ok(None);
    }
    let depth = reth_chainspec::qmdb::deferred_execution_depth_at(genesis, header.timestamp);
    if depth != 1 {
        bail!("deferred execution depth {depth}: a snapshot join supports depth 1 only");
    }
    let Some(path) = anchor else {
        bail!(
            "the chain defers execution: the state after block {} is certified by block {}'s header; pass it as --anchor",
            header.number,
            header.number + 1
        );
    };
    let headers = read_headers_from_file(path)?;
    let qc = commit_qc.map(read_bytes_or_hex).transpose()?;
    let rules = n42_engine_types::hotstuff_consensus::chain_header_rules(chain);
    let named = check_anchor_chain(&rules, (header.number, header.hash_slow()), &headers, qc.as_deref())?;
    println!("anchor: block {} certified by a CommitQC on block {named}", header.number + 1);
    Ok(headers.into_iter().next())
}

/// Checks the anchor chain of a snapshot at `head`: `headers` start at the
/// head's child and link parent to child; each passes the chain's header
/// rules (on profile 1: the fields, the proposer's seal and any embedded QC,
/// a commit-domain QC of the genesis set, B1/B2/E13); and a `CommitQC` names
/// one of them -- `commit_qc` if given, else one embedded in a later header
/// (SYNC §5.3.1: a `CommitQC` on a block at or past P+k). Returns the number of
/// the block the QC names.
fn check_anchor_chain(
    rules: &n42_h2_consensus::HeaderRules,
    head: (u64, B256),
    headers: &[n42_header::N42Header],
    commit_qc: Option<&[u8]>,
) -> eyre::Result<u64> {
    let Some(first) = headers.first() else { bail!("--anchor holds no header") };
    n42::snapshot_anchor::check_child(first, head)?;
    let hashes: Vec<B256> = headers.iter().map(|h| h.hash_slow()).collect();
    for (i, h) in headers.iter().enumerate() {
        if i > 0 && (h.number != headers[i - 1].number + 1 || h.parent_hash != hashes[i - 1]) {
            bail!("--anchor: header {} does not follow header {}", h.number, headers[i - 1].number);
        }
        rules.check_header(h).map_err(|e| eyre::eyre!("--anchor: header {}: {e}", h.number))?;
    }
    let (Some(schedule), Some(identity)) = (&rules.proposers, rules.chain) else {
        bail!("the chain has no profile-1 validator set to check a CommitQC against");
    };
    let verify = |qc: &[u8]| -> eyre::Result<Option<u64>> {
        let extra = n42_h2_consensus::HeaderExtra { view: 0, qc: qc.to_vec(), seal: None };
        n42_h2_consensus::header_rules::verify_profile1_qc(&extra, schedule, identity).map_err(|e| eyre::eyre!("CommitQC: {e}"))?;
        let wire = n42_h2_wire::h2_wire::decode_h2_qc(qc).map_err(|e| eyre::eyre!("CommitQC: {e}"))?;
        Ok(hashes.iter().position(|hash| *hash == wire.block_hash).map(|i| headers[i].number))
    };
    if let Some(qc) = commit_qc {
        return verify(qc)?.ok_or_else(|| eyre::eyre!("--commit-qc names no header of --anchor"));
    }
    for h in &headers[1..] {
        let extra = n42_h2_consensus::decode_profile1_extra(&h.extra_data).map_err(|e| eyre::eyre!("{e}"))?;
        if extra.qc.is_empty() {
            continue;
        }
        if let Some(number) = verify(&extra.qc)? {
            return Ok(number);
        }
    }
    bail!(
        "no CommitQC names block {} or a later header of --anchor: pass more headers after it, or --commit-qc",
        first.number
    )
}

/// The portable snapshot's tree, once it is known to be at `head` on this
/// chain with the header's `root`.
fn authenticated_tree(
    portable: &[u8],
    chain: &reth_chainspec::ChainSpec,
    head: (u64, B256),
    root: B256,
) -> eyre::Result<QmdbCompatTree> {
    // Either layout: v1, or v2 whose tombstones rebuild as hash-only slots.
    // The stream is authenticated first with bounded memory (chain, genesis,
    // head and root), so a malformed snapshot is refused before `decode`
    // expands its dead twigs into placeholder slots.
    let verified = verify_portable_stream(portable, chain.chain().id(), &chain.genesis_hash().0)
        .map_err(|e| eyre::eyre!("portable snapshot: {e}"))?;
    let at = (verified.block_number, B256::from(verified.block_hash));
    if at != head {
        bail!("the portable snapshot is at block {} {}, the header at {} {}", at.0, at.1, head.0, head.1);
    }
    if B256::from(verified.root) != root {
        bail!("the portable snapshot's root {} is not the header's state root {root}", B256::from(verified.root));
    }
    let (_, snapshot) = QmdbPortableTree::decode(portable).map_err(|e| eyre::eyre!("portable snapshot: {e}"))?;
    let at = (snapshot.block_number, B256::from(snapshot.block_hash));
    if at != head {
        bail!("the portable snapshot is at block {} {}, the header at {} {}", at.0, at.1, head.0, head.1);
    }
    let tree = snapshot
        .verify_and_build(chain.chain().id(), &chain.genesis_hash().0)
        .map_err(|e| eyre::eyre!("portable snapshot: {e}"))?;
    if B256::from(tree.root()) != root {
        bail!("the portable snapshot's root {} is not the header's state root {root}", B256::from(tree.root()));
    }
    Ok(tree)
}

/// Checks a state dump row by row against the snapshot's tree: each account
/// and non-zero slot must be the tree's leaf, addresses strictly ascending
/// (so no row is counted twice), and at the end every live leaf must have
/// been a row. An empty-account leaf (`[0]`) without a row is counted apart
/// and refused in [`DumpCheck::finish`]: the plain state would not carry it.
struct DumpCheck<'a> {
    tree: &'a QmdbCompatTree,
    /// Live leaves that are empty accounts ([`retained_empty_accounts`]).
    retained_empty: u64,
    last: Option<Address>,
    /// Leaves the rows matched.
    matched: u64,
    /// Rows that were empty accounts (leaf value `[0]`).
    empty_rows: u64,
    /// Those of them with storage.
    empty_rows_with_storage: u64,
}

/// gov5's leaf for an account with no nonce, balance or code.
const EMPTY_ACCOUNT_LEAF: [u8; 1] = [0];

/// Why a snapshot with `unrowed` empty-account leaves no dump row names is
/// refused, by `init` and, before it writes one, by `export`.
fn unrowed_empty_leaves(unrowed: u64) -> String {
    format!(
        "the snapshot holds {unrowed} empty-account leaves that the plain state does not carry; clients may compute different roots when one is touched — do not start; call the coordinator"
    )
}

/// The empty-account leaves of a snapshot an init accepted: every one has a
/// dump row (so a plain-state row), none is left without.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct EmptyLeaves {
    /// Live leaves that are empty accounts.
    retained: u64,
    /// Dump rows that were empty accounts.
    rows: u64,
    /// Those of them with storage.
    rows_with_storage: u64,
}

impl EmptyLeaves {
    fn print(self) {
        println!(
            "retained empty accounts: {} (dump rows: {}, without a row: {})",
            self.retained,
            self.rows,
            self.retained - self.rows
        );
    }
}

impl<'a> DumpCheck<'a> {
    const fn new(tree: &'a QmdbCompatTree, retained_empty: u64) -> Self {
        Self { tree, retained_empty, last: None, matched: 0, empty_rows: 0, empty_rows_with_storage: 0 }
    }

    fn row(&mut self, address: &Address, account: &GenesisAccount) -> eyre::Result<()> {
        if self.last.is_some_and(|last| last >= *address) {
            bail!("state dump rows must be in strictly ascending address order: {address} after {:?}", self.last);
        }
        self.last = Some(*address);
        let code_hash = account.code.as_ref().map_or(alloy_primitives::KECCAK256_EMPTY, keccak256);
        let leaf = encode_gov5_account_value(
            account.nonce.unwrap_or_default(),
            &account.balance.to_be_bytes::<32>(),
            &code_hash.0,
        );
        if self.tree.get(&gov5_account_key(&address.0 .0)) != Some(leaf.as_slice()) {
            bail!("account {address} is not authenticated by the QMDB root");
        }
        self.matched += 1;
        if leaf == EMPTY_ACCOUNT_LEAF {
            self.empty_rows += 1;
            self.empty_rows_with_storage += u64::from(account.storage.as_ref().is_some_and(|s| !s.is_empty()));
        }
        for (slot, value) in account.storage.iter().flatten() {
            // A zero slot has no leaf, so it matched nothing, yet it was
            // written and counted: it could stand in for a missing row in
            // the slot total a manifest is compared with.
            if *value == B256::ZERO {
                bail!("storage {address} {slot} is a zero-value row; a state dump carries only non-zero slots");
            }
            let committed = self.tree.get(&gov5_storage_key(&address.0 .0, &slot.0));
            if committed != Some(value.as_slice()) {
                bail!("storage {address} {slot} is not authenticated by the QMDB root");
            }
            self.matched += 1;
        }
        Ok(())
    }

    /// Refuses an incomplete dump, and one that leaves an empty-account
    /// leaf without a row: execution reads the plain state, so a later touch
    /// of such an account (a 0-value transfer) finds nothing to delete while
    /// gov5 deletes the leaf (EIP-161), and the roots part.
    fn finish(self) -> eyre::Result<EmptyLeaves> {
        let retained_empty = self.retained_empty;
        let live = self.tree.len() as u64;
        if self.empty_rows > retained_empty || self.matched != live - retained_empty + self.empty_rows {
            bail!(
                "the state dump is incomplete: {} rows for {live} live QMDB keys ({retained_empty} retained empty accounts)",
                self.matched
            );
        }
        let unrowed = retained_empty - self.empty_rows;
        if unrowed > 0 {
            bail!("{}", unrowed_empty_leaves(unrowed));
        }
        Ok(EmptyLeaves { retained: retained_empty, rows: self.empty_rows, rows_with_storage: self.empty_rows_with_storage })
    }
}

/// The live leaves of `tree` that are empty accounts (value `[0]`), which
/// QMDB keeps and a dump read from the plain state drops.
fn retained_empty_accounts(tree: &QmdbCompatTree) -> u64 {
    (0..tree.next_slot())
        .filter(|slot| tree.slot_active(*slot) == Some(true))
        .filter(|slot| tree.entry_at(*slot).is_some_and(|entry| entry.value == EMPTY_ACCOUNT_LEAF))
        .count() as u64
}

/// Writes the accounts of a state dump at `block`, as reth 2.5 stores them:
/// hashed accounts and storage in MDBX, one changeset entry per account and
/// slot ("created at `block`") in the static files, the history indices in
/// `RocksDB`, bytecodes once. Chunked commits keep memory flat. `check` sees
/// each account before it is written.
///
/// The dump is the whole state: what the genesis initialisation wrote is
/// cleared first ([`clear_genesis_state`]), and the tables must hold the
/// dump's rows and no other at the end ([`check_state_tables`]). The caller
/// restores the forest a node starts from only after that.
fn write_state_v2<PF>(
    provider_factory: &PF,
    block: u64,
    lines: impl Iterator<Item = std::io::Result<String>>,
    strict: bool,
    mut check: impl FnMut(&Address, &GenesisAccount) -> eyre::Result<()>,
) -> eyre::Result<(u64, u64)>
where
    PF: DatabaseProviderFactory<
        ProviderRW: StaticFileProviderFactory
                        + DBProvider<Tx: DbTxMut>
                        + StorageSettingsCache
                        + RocksDBProviderFactory
                        + reth_provider::NodePrimitivesProvider,
    >,
{
    let history_list = IntegerList::new([block])?;
    let mut seen_bytecodes: B256Set = B256Set::default();
    let mut provider_rw = provider_factory.database_provider_rw()?;
    let static_file_provider = provider_rw.static_file_provider();
    let rocksdb_provider = provider_rw.rocksdb_provider();
    let mut history_batch = rocksdb_provider.batch_with_auto_commit();
    // A fresh datadir has no changesets; a segment file that starts below
    // the head would put the head's entries in the wrong file.
    for segment in [StaticFileSegment::AccountChangeSets, StaticFileSegment::StorageChangeSets] {
        if let Some(highest) = static_file_provider.get_highest_static_file_block(segment)
            && highest < block
        {
            static_file_provider.delete_segment(segment)?;
        }
    }
    clear_genesis_state(&provider_rw)?;
    let (mut accounts, mut slots, mut units) = (0u64, 0u64, 0usize);
    {
        let mut account_writer =
            static_file_provider.get_writer(block, StaticFileSegment::AccountChangeSets)?;
        let mut storage_writer =
            static_file_provider.get_writer(block, StaticFileSegment::StorageChangeSets)?;
        for empty in account_writer.next_block_number()..block {
            account_writer.append_account_changeset(Vec::new(), empty)?;
        }
        account_writer.begin_account_changeset(block)?;
        for empty in storage_writer.next_block_number()..block {
            storage_writer.append_storage_changeset(Vec::new(), empty)?;
        }
        storage_writer.begin_storage_changeset(block)?;

        for line in lines {
            let line = line?;
            let Some(parsed) = dump_line(&line, strict)? else { continue };
            check(&parsed.address, &parsed.account)?;
            let account_slots = parsed.account.storage.as_ref().map_or(0, |s| s.len());
            if units > 0 && units + 1 + account_slots > COMMIT_UNITS {
                history_batch.commit()?;
                DbTx::commit(provider_rw.into_tx())?;
                provider_rw = provider_factory.database_provider_rw()?;
                history_batch = rocksdb_provider.batch_with_auto_commit();
                seen_bytecodes = B256Set::default();
                units = 0;
                println!("written: {accounts} accounts, {slots} slots");
            }
            let tx = provider_rw.tx_ref();
            let address = parsed.address;
            let genesis_account = &parsed.account;
            let bytecode_hash = match &genesis_account.code {
                Some(code) => {
                    let bytecode = Bytecode::new_raw_checked(code.clone())
                        .map_err(|e| eyre::eyre!("invalid bytecode for {address}: {e}"))?;
                    let hash = bytecode.hash_slow();
                    if seen_bytecodes.insert(hash) {
                        tx.put::<tables::Bytecodes>(hash, bytecode)?;
                    }
                    Some(hash)
                }
                None => None,
            };
            let account = Account {
                nonce: genesis_account.nonce.unwrap_or_default(),
                balance: genesis_account.balance,
                bytecode_hash,
            };
            let hashed_address = keccak256(address);
            tx.put::<tables::HashedAccounts>(hashed_address, account)?;
            account_writer.append_account_changeset_entry(AccountBeforeTx { address, info: None })?;
            history_batch.put::<tables::AccountsHistory>(ShardedKey::new(address, u64::MAX), &history_list)?;
            if let Some(storage) = &genesis_account.storage {
                let mut hashed_storage = tx.cursor_dup_write::<tables::HashedStorages>()?;
                for (&key, &value) in storage {
                    let value = U256::from_be_bytes(value.0);
                    hashed_storage.upsert(hashed_address, &StorageEntry { key: keccak256(key), value })?;
                    storage_writer.append_storage_changeset_entry(StorageBeforeTx {
                        address,
                        key,
                        value: U256::ZERO,
                    })?;
                    history_batch.put::<tables::StoragesHistory>(
                        StorageShardedKey::new(address, key, u64::MAX),
                        &history_list,
                    )?;
                }
            }
            accounts += 1;
            slots += account_slots as u64;
            units += 1 + account_slots;
        }
    }
    history_batch.commit()?;
    DbTx::commit(provider_rw.into_tx())?;
    static_file_provider.finalize()?;
    check_state_tables(provider_factory.database_provider_rw()?.tx_ref(), accounts, slots)?;
    Ok((accounts, slots))
}

/// Empties the tables the genesis initialisation wrote the allocation to:
/// the hashed accounts and storages (a duplicate-sorted table, where a slot's
/// new value would stand beside its old one), the trie nodes over them and
/// both history indices. Its
/// changesets go with their static-file segments; its bytecodes are keyed by
/// hash and stay.
fn clear_genesis_state<P>(provider_rw: &P) -> eyre::Result<()>
where
    P: DBProvider<Tx: DbTxMut> + RocksDBProviderFactory,
{
    let tx = provider_rw.tx_ref();
    tx.clear::<tables::HashedAccounts>()?;
    tx.clear::<tables::HashedStorages>()?;
    tx.clear::<tables::AccountsTrie>()?;
    tx.clear::<tables::StoragesTrie>()?;
    let rocksdb = provider_rw.rocksdb_provider();
    rocksdb.clear::<tables::AccountsHistory>()?;
    rocksdb.clear::<tables::StoragesHistory>()?;
    Ok(())
}

/// The hashed state tables hold `accounts` accounts and `slots` storage rows,
/// every duplicate counted. The dump's rows are all in them and are distinct,
/// so with these totals they hold nothing else. The totals are the database's
/// own row counts, so no table is walked.
fn check_state_tables<TX: DbTx>(tx: &TX, accounts: u64, slots: u64) -> eyre::Result<()> {
    let held = (tx.entries::<tables::HashedAccounts>()? as u64, tx.entries::<tables::HashedStorages>()? as u64);
    if held != (accounts, slots) {
        bail!(
            "the state tables hold {} accounts and {} storage rows, the state dump {accounts} accounts and {slots} slots",
            held.0,
            held.1
        );
    }
    Ok(())
}

fn export(args: ExportArgs, runtime: reth_tasks::Runtime) -> eyre::Result<()> {
    let chain = args.env.chain.clone();
    refuse_profile1_overrides(&chain.genesis)?;
    require_qmdb(&chain)?;
    let Environment { provider_factory, data_dir, .. } =
        args.env.init::<N42Node>(AccessRights::RO, runtime)?;
    import_sign::check_startable(&data_dir.data_dir().join("qmdb")).map_err(|err| eyre::eyre!(err))?;
    let provider = provider_factory.provider()?;
    let number = provider.last_block_number()?;
    let header = provider
        .header_by_number(number)?
        .ok_or_else(|| eyre::eyre!("no header for block {number}"))?;
    let hash = provider.block_hash(number)?.ok_or_else(|| eyre::eyre!("no hash for block {number}"))?;
    println!("head: block {number} {hash} state root {}", header.state_root);

    let mut header_rlp = Vec::new();
    alloy_rlp::Encodable::encode(&header, &mut header_rlp);
    let (out, qmdb_out, header_path) = match &args.bundle {
        Some(dir) => {
            fs::create_dir_all(dir)?;
            (dir.join(bundle::STATE), dir.join(bundle::QMDB), dir.join(bundle::HEADER))
        }
        None => {
            let out = args.out.clone().ok_or_else(|| eyre::eyre!("--out"))?;
            let header_path = out.with_extension("jsonl.header.rlp");
            (out, args.qmdb_out.clone().ok_or_else(|| eyre::eyre!("--qmdb-out"))?, header_path)
        }
    };
    fs::write(&header_path, &header_rlp)?;

    println!("header -> {}", header_path.display());

    let qmdb = QmdbNodeState::new(chain.inner().clone(), data_dir.data_dir().join("qmdb"));
    let format = profile1_format(&chain.genesis, args.format)?;
    let portable = qmdb.portable_export_as(chain.chain().id(), chain.genesis_hash(), format)?;
    // The forest's persisted head must be the database's: the snapshot and
    // the state rows describe one block. A running node's forest settles
    // ahead of its database; export from a stopped one.
    let mut empty_leaves = std::collections::HashSet::new();
    let verified = verify_portable_stream_with(portable.as_slice(), chain.chain().id(), &chain.genesis_hash().0, |key, value| {
        if value == EMPTY_ACCOUNT_LEAF {
            empty_leaves.insert(*key);
        }
    })
    .map_err(|e| eyre::eyre!("portable snapshot: {e}"))?;
    if (verified.block_number, B256::from(verified.block_hash)) != (number, hash) {
        bail!(
            "the QMDB forest is at block {} {}, the database at {number} {hash}: export from a stopped node",
            verified.block_number,
            B256::from(verified.block_hash)
        );
    }
    let root = B256::from(verified.root);
    fs::write(&qmdb_out, &portable)?;
    let dump = write_state_dump(&provider, &provider_factory.latest()?, &chain.genesis, number, root, &empty_leaves, &out);
    let (accounts, slots, empty_rows) = match dump {
        Ok(counts) => counts,
        Err(err) => {
            // Nothing `init` would refuse is left behind.
            for path in [&out, &qmdb_out, &header_path] {
                let _ = fs::remove_file(path);
            }
            return Err(err);
        }
    };
    println!("state: {accounts} accounts, {slots} slots at block {number} (root {root}) -> {}", out.display());
    println!("empty-account leaves: {}, every one a dump row ({empty_rows} empty-account rows)", empty_leaves.len());
    if let Some(dir) = &args.bundle {
        // Block P in gov5's form, which gov5's importer stores as its head.
        let block = reth_provider::BlockReader::block_by_number(&provider, number)?
            .ok_or_else(|| eyre::eyre!("no block body for block {number}"))?;
        let transactions: Vec<alloy_primitives::Bytes> =
            block.body.transactions.iter().map(|tx| alloy_eips::eip2718::Encodable2718::encoded_2718(tx).into()).collect();
        let rewards = n42_h2_consensus::withdrawals_to_rewards(block.body.withdrawals.as_ref().map_or(&[][..], |w| w.as_slice()));
        let rlp = n42_h2_consensus::block_body::encode_block_rlp_raw(&block.header, &transactions, &rewards, None);
        fs::write(dir.join(bundle::BLOCK), rlp)?;
        println!("block {number} -> {}", dir.join(bundle::BLOCK).display());
    }
    let format = PortableFormat::detect(&portable).map_or_else(|| "?".to_owned(), |format| format.to_string());
    println!("QMDB snapshot ({format}): {} bytes -> {}", portable.len(), qmdb_out.display());
    Ok(())
}

/// Compares the exported snapshot, already checked in itself, with `next`, the
/// header of the block after the pivot, which carries the state the snapshot
/// holds. An exporter that executed the pivot wrongly has a snapshot that is
/// consistent in itself and a root the chain does not know: every node
/// started from such a bundle would be wrong from its first block.
fn check_exported_root(verified: &n42_twig_core::qmdb_compat::QmdbPortableVerification, next: &n42_header::N42Header) -> eyre::Result<()> {
    if B256::from(verified.root) != next.state_root {
        bail!(
            "the exported snapshot at block {} has root {}, the next header {} carries {}: this node's state is not the chain's; export from another node",
            verified.block_number,
            B256::from(verified.root),
            next.number,
            next.state_root
        );
    }
    Ok(())
}

fn anchor(args: AnchorArgs) -> eyre::Result<()> {
    let chain = <SnapshotChainSpecParser as reth_cli::chainspec::ChainSpecParser>::parse(&args.chain)?;
    refuse_profile1_overrides(&chain.genesis)?;
    let dir = &args.bundle;
    let header = read_header_from_file(&dir.join(bundle::HEADER))?;
    let head = (header.number, header.hash_slow());
    let mut headers = read_headers_from_file(&args.headers)?;
    headers.sort_by_key(|h| h.number);
    headers.dedup_by_key(|h| h.number);
    let above: Vec<_> = headers.iter().filter(|h| h.number > head.0).cloned().collect();
    let rules = n42_engine_types::hotstuff_consensus::chain_header_rules(&*chain);
    // The first header past P+1 whose embedded QC names P+1 or later.
    let mut found = None;
    for end in 2..=above.len() {
        let carrier = &above[end - 1];
        let extra = n42_h2_consensus::decode_profile1_extra(&carrier.extra_data).map_err(|e| eyre::eyre!("{e}"))?;
        if extra.qc.is_empty() {
            continue;
        }
        if let Ok(named) = check_anchor_chain(&rules, head, &above[..end - 1], Some(&extra.qc)) {
            found = Some((named, extra.qc));
            break;
        }
    }
    let Some((named, qc)) = found else {
        bail!("no header in --headers embeds a CommitQC on block {} or later; pass more headers", head.0 + 1)
    };
    let wire = n42_h2_wire::h2_wire::decode_h2_qc(&qc).map_err(|e| eyre::eyre!("{e}"))?;
    let lowest = head.0.saturating_sub(255).max(1);
    let mut descending: Vec<_> = headers.iter().filter(|h| h.number >= lowest && h.number <= named).cloned().collect();
    descending.reverse();
    if descending.len() as u64 != named - lowest + 1 {
        bail!("--headers must hold every header {lowest}..={named}");
    }
    bundle::check_descending_links(&descending, chain.genesis_hash())?;
    if descending.iter().find(|h| h.number == head.0).map(|h| h.hash_slow()) != Some(head.1) {
        bail!("--headers' block {} is not the bundle's header", head.0);
    }
    let portable = fs::read(dir.join(bundle::QMDB))?;
    let mut empty_leaves = 0_u64;
    let verified = verify_portable_stream_with(portable.as_slice(), chain.chain().id(), &chain.genesis_hash().0, |_, value| {
        empty_leaves += u64::from(value == EMPTY_ACCOUNT_LEAF);
    })
    .map_err(|e| eyre::eyre!("portable snapshot: {e}"))?;
    let (mut accounts, mut slots, mut empty_accounts, mut empty_with_storage) = (0u64, 0u64, 0u64, 0u64);
    for line in BufReader::new(fs::File::open(dir.join(bundle::STATE))?).lines().skip(1) {
        let row: DumpLine = serde_json::from_str(&line?)?;
        accounts += 1;
        let account_slots = row.account.storage.map_or(0, |s| s.len() as u64);
        slots += account_slots;
        // gov5's definition: nonce 0, balance 0, empty code (leaf `[0]`).
        if row.account.nonce.unwrap_or_default() == 0
            && row.account.balance.is_zero()
            && row.account.code.as_ref().is_none_or(|code| code.is_empty())
        {
            empty_accounts += 1;
            empty_with_storage += u64::from(account_slots > 0);
        }
    }
    // `empty_counts_complete` means counted and covered (gov5): every `[0]`
    // leaf has its row. A bundle that is not covered is not written.
    if empty_leaves != empty_accounts {
        if empty_leaves > empty_accounts {
            bail!("{}; anchor writes no bundle", unrowed_empty_leaves(empty_leaves - empty_accounts));
        }
        bail!("the dump has {empty_accounts} empty-account rows for {empty_leaves} empty-account leaves; anchor writes no bundle");
    }
    let next = above[0].clone();
    // Before anything of the anchor is written: a refused bundle stays without one.
    check_exported_root(&verified, &next)?;
    // Block P+1, when whoever exported put it there.
    let next_block = dir.join(bundle::NEXT_BLOCK);
    if next_block.exists() {
        n42_h2_consensus::check_next_block(&fs::read(&next_block)?, next.hash_slow(), n42_qmdb_reth::profile1::is_profile1(&chain.genesis))
            .map_err(|e| eyre::eyre!("{}: {e}", next_block.display()))?;
    }
    let mut rlp = Vec::new();
    alloy_rlp::Encodable::encode(&next, &mut rlp);
    fs::write(dir.join(bundle::NEXT_HEADER), rlp)?;
    fs::write(dir.join(bundle::COMMIT_QC), bundle::encode_commit_qc_payload(&qc, &descending)?)?;

    let mut files_sha256 = std::collections::BTreeMap::new();
    for name in [bundle::STATE, bundle::HEADER, bundle::QMDB, bundle::NEXT_HEADER, bundle::COMMIT_QC, bundle::BLOCK, bundle::NEXT_BLOCK] {
        if dir.join(name).exists() {
            files_sha256.insert(name.to_owned(), bundle::sha256_file(&dir.join(name))?);
        }
    }
    let mut extra = std::collections::BTreeMap::new();
    extra.insert("root_label".to_owned(), serde_json::json!("post_state_root is the state after executing pivot_number; it equals header(pivot_number+1).Root (deferred depth 1); header(pivot_number).Root is the state after pivot_number-1"));
    extra.insert("anchor_domain".to_owned(), serde_json::json!("H2-v4 commit (phase 3, changesHash 0), genesis validator set, >= n-f signers"));
    extra.insert("accounts".to_owned(), serde_json::json!(accounts));
    extra.insert("storage_slots".to_owned(), serde_json::json!(slots));
    extra.insert("qmdb_live_leaves".to_owned(), serde_json::json!(verified.live_count));
    extra.insert(NEXT_SLOT.to_owned(), serde_json::json!(verified.next_slot));
    // gov5's empty-account counters, written together with the flag once
    // every `[0]` leaf has its row (checked above), so retained is 0.
    extra.insert("empty_counts_complete".to_owned(), serde_json::json!(true));
    extra.insert("empty_accounts".to_owned(), serde_json::json!(empty_accounts));
    extra.insert("empty_accounts_with_storage".to_owned(), serde_json::json!(empty_with_storage));
    extra.insert("retained_empty".to_owned(), serde_json::json!(empty_leaves - empty_accounts));
    let manifest = bundle::Manifest {
        format: bundle::FORMAT.to_owned(),
        chain_id: chain.chain().id(),
        genesis_hash: chain.genesis_hash(),
        pivot_number: head.0,
        pivot_hash: head.1,
        post_state_root: next.state_root,
        deferred_depth: 1,
        anchor_qc_view: wire.view,
        anchor_block_number: named,
        anchor_block_hash: wire.block_hash,
        anchor_lowest_header: lowest,
        files_sha256,
        extra,
    };
    fs::write(dir.join(bundle::MANIFEST), serde_json::to_vec_pretty(&manifest)?)?;
    println!(
        "anchor: pivot {} next {} QC view {} on block {named}, headers {named}..{lowest} -> {}",
        head.0,
        next.hash_slow(),
        wire.view,
        dir.display()
    );
    Ok(())
}

/// An account's dump row, or `None` for an EIP-161 empty account (no nonce,
/// balance, code or storage): the plain state gov5 dumps from drops those,
/// and QMDB holds none for a zero-balance genesis entry, which reth's hashed
/// state keeps (devnet-fleet `LATE_SNAPSHOT` on `n42_devnet.json`). `init`
/// refuses a dump without a row for an empty leaf QMDB does retain, so an
/// export of such a state is refused at init.
fn dump_account(
    nonce: u64,
    balance: U256,
    code: Option<alloy_primitives::Bytes>,
    storage: std::collections::BTreeMap<B256, B256>,
) -> Option<GenesisAccount> {
    if nonce == 0 && balance.is_zero() && code.is_none() && storage.is_empty() {
        return None;
    }
    Some(GenesisAccount {
        nonce: Some(nonce),
        balance,
        code,
        storage: (!storage.is_empty()).then_some(storage),
        private_key: None,
    })
}

/// One account line of the JSONL this node writes (reth `init-state`'s, as
/// gov5's `n42-reth-state-dump` writes it).
#[derive(Debug, serde::Serialize)]
struct DumpRow<'a> {
    address: Address,
    #[serde(flatten)]
    account: &'a GenesisAccount,
}

/// Writes the state at `block` as reth `init-state` JSONL: `{"root": root}`
/// (the state root after `block`: under deferred execution header N+1's, not
/// header N's) then one line per account in ascending address order. The
/// database keeps the state hashed, so the preimages come from the genesis
/// allocation and the changesets of blocks 1..=block, which name every
/// address and plain slot key ever written (a snapshot-initialised node has
/// one changeset entry per account and slot at its snapshot block); the
/// values from the state at `block`. `init` proves each row against the
/// portable snapshot and refuses a dump that misses a live key. Every
/// `[0]` leaf of `empty_leaves` whose address a candidate's Blake3 key
/// matches (the Prague system caller included) gets an empty row; one left
/// unnamed refuses the dump, with `init`'s words. Returns the rows, the
/// slots and the empty-account rows.
fn write_state_dump<P>(
    provider: &P,
    state: &dyn reth_provider::StateProvider,
    genesis: &alloy_genesis::Genesis,
    block: u64,
    root: B256,
    empty_leaves: &std::collections::HashSet<[u8; 32]>,
    out: &std::path::Path,
) -> eyre::Result<(u64, u64, u64)>
where
    P: reth_provider::ChangeSetReader + reth_provider::StorageChangeSetReader,
{
    use std::collections::{BTreeMap, BTreeSet};
    use std::io::Write as _;
    let mut keys: BTreeMap<Address, BTreeSet<B256>> = BTreeMap::new();
    for (address, account) in &genesis.alloc {
        keys.entry(*address).or_default().extend(account.storage.iter().flatten().map(|(slot, _)| *slot));
    }
    for number in 1..=block {
        for change in provider.account_block_changeset(number)? {
            keys.entry(change.address).or_default();
        }
        for (key, entry) in provider.storage_changeset(number)? {
            keys.entry(key.address()).or_default().insert(entry.key);
        }
    }
    // The Prague system caller's leaf is QMDB's alone (gov5 writes it on
    // every Prague block; reth's state drops the caller), so no changeset
    // names it: it is a candidate, and a row only if its key is a `[0]` leaf.
    keys.entry(n42_qmdb_reth::changes::PRAGUE_SYSTEM_CALLER).or_default();
    let mut file = std::io::BufWriter::new(fs::File::create(out).wrap_err("state file")?);
    writeln!(file, "{}", serde_json::json!({ "root": root }))?;
    let (mut accounts, mut slots, mut empty_rows) = (0u64, 0u64, 0u64);
    for (address, slot_keys) in keys {
        // An empty account whose `[0]` leaf QMDB keeps gets a row even when
        // the plain state dropped it (EIP-161) or never had it: `init`
        // refuses a leaf without one.
        let empty_leaf = empty_leaves.contains(&gov5_account_key(&address.0 .0));
        let account = match state.basic_account(&address)? {
            Some(account) => account,
            None if empty_leaf => Account::default(),
            None => continue,
        };
        let code = match account.bytecode_hash {
            Some(hash) if hash != alloy_primitives::KECCAK256_EMPTY => Some(
                state
                    .bytecode_by_hash(&hash)?
                    .ok_or_else(|| eyre::eyre!("no bytecode {hash} for {address}"))?
                    .original_bytes(),
            ),
            _ => None,
        };
        let mut storage = std::collections::BTreeMap::new();
        for slot in slot_keys {
            if let Some(value) = state.storage(address, slot)?.filter(|value| !value.is_zero()) {
                storage.insert(slot, B256::from(value.to_be_bytes::<32>()));
            }
        }
        let is_empty = account.nonce == 0 && account.balance.is_zero() && code.is_none();
        let account = match dump_account(account.nonce, account.balance, code, storage) {
            Some(account) => account,
            None if empty_leaf => GenesisAccount { nonce: Some(0), ..Default::default() },
            None => continue,
        };
        empty_rows += u64::from(is_empty && empty_leaf);
        slots += account.storage.as_ref().map_or(0, |s| s.len() as u64);
        serde_json::to_writer(&mut file, &DumpRow { address, account: &account })?;
        writeln!(file)?;
        accounts += 1;
    }
    file.flush()?;
    // A `[0]` leaf no row names: `init` would refuse the bundle.
    let unnamed = (empty_leaves.len() as u64).saturating_sub(empty_rows);
    if unnamed > 0 {
        bail!("{}; export cannot name them", unrowed_empty_leaves(unnamed));
    }
    Ok((accounts, slots, empty_rows))
}

#[cfg(test)]
#[path = "init_snapshot_tests.rs"]
mod tests;
