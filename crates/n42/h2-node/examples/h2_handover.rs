// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The handover file of a sealed validator directory (`n42_h2_node::handover`).
//!
//! ```text
//! h2_handover export --chain <genesis.json> --index <i> --datadir <sealed dir> \
//!     --log <file> [--log <file> ...] --out <new dir> [--execution-halt <block hash>]
//! h2_handover check --chain <genesis.json> --index <i> --file <handover.json> \
//!     [--vote-floor <view>] [--qc <hex>]
//! h2_handover second-look --file <handover.json> --datadir <sealed dir>
//! h2_handover look --chain <genesis.json> --datadir <dir> (--index <i> | --observer)
//! ```
//!
//! `export` runs after the member's last stop. It only reads `--datadir`, but for
//! two marks: the vote-floor file in a state that no earlier version takes, and
//! `handed-over`, after which that directory is never started again. Before the first
//! one it prints `NO WAY BACK`; every refusal comes before that line. It
//! needs all logs of that directory from its first start on. Made again, it gives
//! the same file or none, and none once a start has taken the file. A member that
//! has halted on a committed block, which its execution layer refused, is exported
//! only with `--execution-halt` and that block, on the coordinator's written word;
//! the new directory goes on in the halt. `check` is
//! what a start will check. `second-look` compares the sealed directory with the
//! file, as the new member's start does by itself. Both hold the locks of the
//! sealed directory while they run, as a member does, and are refused while
//! another process has them. No command takes or opens a secret key. Exit code 0
//! is the only "yes".
//!
//! `look` says what a plain restart would find in a member's consensus directory, in
//! the four lines of `n42_h2_node::look`, and nothing else on stdout; more on stderr.
//! It writes nothing. Exit code 0: `restart=yes` or `waits`; 1: `restart=no`; 2: it
//! could not look, because the member runs, a file cannot be read or an argument is
//! wrong, and stdout is empty. The member is given with `--index`; a node without a
//! key says so with `--observer`.
//!
//! `h2_handover --help` prints the commands and the words of `look`. Behind a command
//! `--help` is no answer of that command: it goes to stderr, with its exit code for
//! "no answer".

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use n42_h2_consensus::protocol::quorum::ConsensusSigningProfile;
use n42_h2_consensus::ValidatorSet;
use n42_h2_node::handover::{export_halted, second_look, Handover, Member};
use n42_h2_primitives::consensus::H2V4ChainIdentity;

type Error = Box<dyn std::error::Error>;

const HELP: &str = "\
h2_handover export --chain <genesis.json> --index <i> --datadir <sealed dir>
    --log <file> [--log <file> ...] --out <new dir> [--execution-halt <block hash>]
    writes the handover file; from the line NO WAY BACK on the directory is never started again
h2_handover check --chain <genesis.json> --index <i> --file <handover.json>
    [--vote-floor <view>] [--qc <hex>]
    says what a start with the file will check
h2_handover second-look --file <handover.json> --datadir <sealed dir>
    compares the sealed directory with the file
h2_handover look --chain <genesis.json> --datadir <dir> (--index <i> | --observer)
    says what a plain restart would find, and writes nothing

look prints four lines:
    look=1 client=rs chain=<id> key=<first 8 hex of the public key|none>
    restart=<yes|waits|no> reason=<word>
    signed=<view|unknown> floor=<view> given=<view> needs=<view>
    halt=<none|double-signature|second-signer|fork|execution> handover=<none|begun|noted|finished|retired>
  signed  no own signature on record is above this view; unknown where the record does not show it
  floor   the floor that the start takes, also while the member only waits under it and signs
          nothing yet; 0: none
  given   the highest floor ever given or collected in this directory
  needs   the member waits for a commit above this view; 0: for none

Exit code of look: 0 restart=yes or waits, 1 restart=no, 2 it could not look (stdout is empty).
Of the other commands: 0 is the only yes.";

/// The member `index` of the chain in the genesis file `path`, configured as
/// `h2_validator` configures it.
fn member(path: &str, index: u32) -> Result<Member, Error> {
    use reth_cli::chainspec::ChainSpecParser as _;
    let spec = n42_qmdb_reth::N42ChainSpecParser::parse(path)?;
    let hotstuff = n42_qmdb_reth::HotStuffGenesisConfig::from_genesis(&spec.genesis)?;
    let profile1 = n42_qmdb_reth::profile1::is_profile1(&spec.genesis);
    if let Some(bytes) = n42_qmdb_reth::profile1::max_block_bytes(&spec.genesis) {
        n42_h2_net::set_max_block_bytes(bytes as u64).map_err(|cap| format!("the block size bound is fixed at {cap} bytes"))?;
    }
    let identity = H2V4ChainIdentity { chain_id: spec.chain().id(), genesis_hash: spec.genesis_hash() };
    let infos = hotstuff.validator_set()?;
    let validators = ValidatorSet::try_new(&infos, (infos.len() as u32).saturating_sub(1) / 3)?;
    let frame_blocks = spec.genesis.config.extra_fields.get_deserialized::<bool>("frameBlocks").and_then(Result::ok).unwrap_or(false);
    Ok(Member {
        identity,
        signing: if hotstuff.interop_v4 { ConsensusSigningProfile::H2V4(identity) } else { ConsensusSigningProfile::Gov5Legacy },
        validators,
        index,
        tenure: hotstuff.leader_tenure.max(1),
        rotate_from: hotstuff.rotate_on_timeout_view,
        epoch_length: hotstuff.epoch_length,
        profile1,
        frame_blocks,
    })
}

#[derive(Default)]
struct Args {
    chain: Option<String>,
    index: Option<u32>,
    datadir: Option<PathBuf>,
    out: Option<PathBuf>,
    file: Option<PathBuf>,
    logs: Vec<PathBuf>,
    vote_floor: Option<u64>,
    qc: Option<String>,
    execution_halt: Option<alloy_primitives::B256>,
    observer: bool,
}

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let command = args.next().unwrap_or_default();
    if matches!(command.as_str(), "--help" | "-h" | "help") {
        println!("{HELP}");
        return ExitCode::SUCCESS;
    }
    match run(&command, args) {
        Ok(code) => ExitCode::from(code),
        Err(err) => {
            eprintln!("Error: {err}");
            ExitCode::from(if command == "look" { 2 } else { 1 })
        }
    }
}

fn run(command: &str, mut args: impl Iterator<Item = String>) -> Result<u8, Error> {
    let mut given = Args::default();
    while let Some(name) = args.next() {
        if matches!(name.as_str(), "--help" | "-h") {
            return Err(format!("no answer, only the help was asked for\n{HELP}").into());
        }
        if name == "--observer" && command == "look" {
            given.observer = true;
            continue;
        }
        let value = args.next().ok_or_else(|| format!("{name} needs a value"))?;
        let doubled = match name.as_str() {
            "--chain" => given.chain.replace(value).is_some(),
            "--index" => given.index.replace(value.parse()?).is_some(),
            "--datadir" => given.datadir.replace(value.into()).is_some(),
            "--out" => given.out.replace(value.into()).is_some(),
            "--file" => given.file.replace(value.into()).is_some(),
            "--vote-floor" => given.vote_floor.replace(value.parse()?).is_some(),
            "--qc" => given.qc.replace(value).is_some(),
            "--execution-halt" => given.execution_halt.replace(value.parse()?).is_some(),
            "--log" => {
                given.logs.push(value.into());
                false
            }
            other => return Err(format!("{other} is no argument of this tool").into()),
        };
        if doubled {
            return Err(format!("{name} is given twice").into());
        }
    }
    let own = || member(given.chain.as_deref().ok_or("--chain is required")?, given.index.ok_or("--index is required")?);
    let file = || given.file.as_deref().ok_or("--file is required");
    let datadir = || given.datadir.as_deref().ok_or("--datadir is required");
    match command {
        "export" => {
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_secs();
            let out: &Path = given.out.as_deref().ok_or("--out is required")?;
            let exported = export_halted(datadir()?, out, &own()?, &given.logs, now, given.execution_halt, |line| println!("NO WAY BACK  : {line}")).map_err(|err| format!("REFUSED: {err}"))?;
            println!("file         : {}", exported.path.display());
            println!("member       : {} {}", exported.file.member_index, exported.file.public_key);
            println!("signed up to : {}", exported.file.signed_up_to);
            println!("lock         : view {} ({:?})", exported.file.lock.view, exported.file.lock.domain);
            println!("blocks       : {} (the lock's block: {:?}, the chain: {:?})", exported.file.blocks.len(), exported.file.lock_block, exported.file.chain);
            if let Some(halt) = &exported.file.halted_execution {
                println!("halted on    : block {} at height {}: the new directory goes on in this halt", halt.block, halt.height);
            }
            for note in exported.notes {
                println!("NOTE         : {note}");
            }
            println!("Not checked  : whether a copy ran elsewhere, whether logs are missing in between.");
        }
        "check" => {
            let member = own()?;
            let refused = |err| format!("REFUSED: {err}");
            let verified = Handover::read(file()?).and_then(|handover| handover.verify(&member)).map_err(refused)?;
            println!("signed up to : {}", verified.signed_up_to);
            println!("least floor  : {}", member.view_after_tc(verified.signed_up_to.max(verified.lock.view))?);
            println!("lock         : view {} ({:?}) block {}", verified.lock.view, verified.domain, verified.lock.block_hash);
            println!("blocks       : {} (the lock's block: {:?})", verified.blocks.len(), verified.lock_block);
            if let Some(halt) = &verified.halted_execution {
                println!("halted on    : block {} at height {}: nothing is signed until the new execution layer has executed it{}", halt.block, halt.height,
                    if halt.qc.is_some() { ", or a bundle at or above it was imported" } else { "; the file holds no commit certificate of it, so a bundle above it does not end that" });
            }
            if let Some(floor) = given.vote_floor {
                verified.check_floor(&member, floor).map_err(refused)?;
                println!("vote floor   : {floor} accepted");
            }
            if let Some(qc) = &given.qc {
                let (qc, domain) = verified.check_replacement(&member, &alloy_primitives::hex::decode(qc)?).map_err(refused)?;
                println!("replacement  : view {} ({domain:?}) block {}", qc.view, qc.block_hash);
            }
        }
        "second-look" => {
            let handover = Handover::read(file()?).map_err(|err| format!("REFUSED: {err}"))?;
            let looked = second_look(&handover, datadir()?).map_err(|err| format!("REFUSED: {err}"))?;
            println!("unchanged    : no process uses {}, and its records are those of the file", datadir()?.display());
            if looked.not_inspected > 0 {
                println!("NOTE         : {} processes of other users could not be looked into; none names the directory in its arguments", looked.not_inspected);
            }
            if !looked.nodes.is_empty() {
                println!("LOOK AT      : {}: nodes of another user", looked.nodes.join(", "));
            }
        }
        "look" => {
            if given.observer == given.index.is_some() {
                return Err("name the member with --index, or a node without a key with --observer".into());
            }
            let chain = given.chain.as_deref().ok_or("--chain is required")?;
            let seen = n42_h2_node::look::look(datadir()?, &member(chain, given.index.unwrap_or(0))?, given.observer)?;
            for note in &seen.notes {
                eprintln!("{note}");
            }
            for line in seen.lines() {
                println!("{line}");
            }
            return Ok(seen.exit_code());
        }
        "" => return Err("give a command: export, check, second-look or look".into()),
        other => return Err(format!("{other} is no command: export, check, second-look or look").into()),
    }
    Ok(0)
}
