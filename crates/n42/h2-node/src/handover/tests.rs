// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::collections::BTreeMap;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::sync::Arc;

use alloy_primitives::{Address, Bytes};
use n42_h2_consensus::{
    seal_header, ConsensusEngine, ConsensusEvent, EpochManager, HeaderExtra, N42Header, ValidatorInfo, VoteCollector,
    ConsensusResult, VoteLogWriter,
};
use n42_h2_primitives::bls::BlsSecretKey;
use n42_h2_consensus::committed_head_marker::{self, Marker};
use n42_h2_primitives::consensus::{ConsensusMessage, EntryCertificate, PrepareQC, Proposal, QcDomain, TimeoutMessage};
use serde_json::{json, Value};

use super::format::{encode_qc, ChainPart, LockBlock, MAX_BLOCKS, MAX_JSON_BYTES};
use super::*;
use crate::block_journal::{BlockJournal, JOURNAL_DIR};
use crate::persistence::{ConsensusCheckpoint, ConsensusStore};
use crate::start_rules::ElHead;

const GENESIS: B256 = B256::repeat_byte(0x48);
const ME: u32 = 2;
const LOG: &str = "vote-log.bin";
const CHECKPOINT: &str = "consensus-checkpoint.json";
const MARK: &str = "handed-over";
const FLOOR: &str = "vote-floor.bin";

fn keys() -> Vec<BlsSecretKey> {
    (0..4u8).map(|i| BlsSecretKey::key_gen(&[0x70 + i; 32]).expect("key")).collect()
}

pub(in crate::handover) fn member() -> Member {
    let infos: Vec<ValidatorInfo> = keys()
        .iter()
        .enumerate()
        .map(|(i, key)| ValidatorInfo { address: Address::with_last_byte(i as u8), bls_public_key: key.public_key(), p2p_peer_id: None })
        .collect();
    let identity = H2V4ChainIdentity { chain_id: 1143, genesis_hash: GENESIS };
    Member {
        identity,
        signing: ConsensusSigningProfile::H2V4(identity),
        validators: ValidatorSet::new(&infos, 1),
        index: ME,
        tenure: 1,
        rotate_from: None,
        epoch_length: 0,
        profile1: false,
        frame_blocks: false,
    }
}

pub(in crate::handover) fn qc(view: u64, block: B256, domain: Domain) -> QuorumCertificate {
    qc_by([0, 1, ME], view, block, domain)
}

/// The same signed by the others alone.
pub(in crate::handover) fn qc_of_others(view: u64, block: B256, domain: Domain) -> QuorumCertificate {
    qc_by([0, 1, 3], view, block, domain)
}

fn qc_by(signers: [u32; 3], view: u64, block: B256, domain: Domain) -> QuorumCertificate {
    let member = member();
    let message = match domain {
        Domain::Prepare => member.signing.vote_message(view, block),
        Domain::Commit => member.signing.commit_message(view, block, B256::ZERO),
    };
    let mut collector = VoteCollector::new(view, block, 4);
    let keys = keys();
    for i in signers {
        collector.add_vote(i, member.signing.sign(&keys[i as usize], &message)).expect("a vote");
    }
    collector.build_qc_with_profile_message(&member.validators, &message, member.signing).expect("a QC")
}

struct Block {
    number: u64,
    hash: B256,
    parent: B256,
    body: Bytes,
}

/// A block proposed in `view`, sealed by member `by`.
fn block(number: u64, parent: B256, view: u64, by: u32) -> Block {
    let mut header = N42Header::from(alloy_consensus::Header {
        number,
        parent_hash: parent,
        extra_data: HeaderExtra::for_view(view).encode(),
        ..Default::default()
    });
    seal_header(&mut header, &keys()[by as usize]).expect("a seal");
    let body = n42_h2_net::encode_block_rlp_raw(&header, &[], &[], None).into();
    Block { number, hash: header.hash_slow(), parent, body }
}

/// A sealed directory with the logs of its life beside it.
struct Sealed {
    root: tempfile::TempDir,
    dir: PathBuf,
}

impl Sealed {
    fn new() -> Self {
        let root = tempfile::tempdir().expect("a dir");
        let dir = root.path().join("sealed");
        std::fs::create_dir(&dir).expect("dir");
        std::fs::write(root.path().join("node.log"), format!("validator    : index {ME} of 4 (f = 1)\nstate        : /x, fresh\nview 1\n")).expect("log");
        Self { root, dir }
    }

    fn store(&self) -> ConsensusStore {
        ConsensusStore::open(&self.dir).expect("open")
    }

    fn vote(&self, view: u64, lock: &QuorumCertificate) {
        self.store().vote_log().expect("log").record_vote(view, lock).expect("vote");
    }

    fn enter(&self, view: u64) {
        self.store().vote_log().expect("log").record_view(view).expect("view");
    }

    fn timeout(&self, view: u64, lock: &QuorumCertificate) {
        self.store().vote_log().expect("log").record_timeout(view, lock).expect("timeout");
    }

    fn journal(&self, block: &Block) {
        BlockJournal::open(self.dir.join(JOURNAL_DIR))
            .expect("journal")
            .append(block.number, block.hash, block.parent, &block.body)
            .expect("append");
    }

    fn checkpoint(&self, view: u64, lock: &QuorumCertificate, commit: &QuorumCertificate) {
        self.store()
            .save(&ConsensusCheckpoint {
                view,
                locked_qc: lock.clone(),
                last_committed_qc: commit.clone(),
                consecutive_timeouts: 0,
                last_voted_view: 0,
                last_commit_voted_view: 0,
            })
            .expect("checkpoint");
    }

    fn marker(&self, commit: &QuorumCertificate, height: Option<u64>) {
        let marker = Marker { hash: commit.block_hash, height, qc: encode_qc(commit).expect("encode").to_vec() };
        committed_head_marker::write(&committed_head_marker::marker_path(&self.dir), &marker).expect("marker");
    }

    /// Enters the view after `qc`'s by it.
    fn enter_by(&self, qc: &QuorumCertificate) {
        let log = self.store().vote_log().expect("log");
        log.record_view_entry(qc.view + 1, &EntryCertificate::Qc(qc.clone())).expect("entry");
    }

    fn out(&self) -> PathBuf {
        self.root.path().join("handover")
    }

    fn logs(&self) -> Vec<PathBuf> {
        vec![self.root.path().join("node.log")]
    }

    fn export(&self) -> Result<Exported, HandoverError> {
        export(&self.dir, &self.out(), &member(), &self.logs(), 1_766_500_000)
    }

    /// Refused, with nothing written and nothing changed.
    fn refused(&self) -> HandoverError {
        let before = tree(&self.dir);
        let err = self.export().expect_err("refused");
        assert_eq!(tree(&self.dir), before, "a refused export changes nothing");
        assert!(!self.out().exists(), "and leaves no file");
        err
    }
}

type Tree = BTreeMap<PathBuf, (u32, u64, (i64, i64), (i64, i64), B256)>;

/// Every name below `dir` with mode, length, times and bytes.
fn tree(dir: &Path) -> Tree {
    let mut out = BTreeMap::new();
    let mut note = |path: &Path| {
        let meta = std::fs::symlink_metadata(path).expect("meta");
        // A file nobody may read is compared by its times alone.
        let bytes = if meta.is_file() { std::fs::read(path).unwrap_or_default() } else { Vec::new() };
        let times = ((meta.mtime(), meta.mtime_nsec()), (meta.ctime(), meta.ctime_nsec()));
        out.insert(path.to_owned(), (meta.mode(), meta.len(), times.0, times.1, sha256(&bytes)));
    };
    note(dir);
    let mut dirs = vec![dir.to_owned()];
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(&dir).expect("read") {
            let path = entry.expect("entry").path();
            note(&path);
            if path.is_dir() {
                dirs.push(path);
            }
        }
    }
    out
}

/// The directory of rehearsal C's shape: a commit in view 547, two blocks
/// above it, the lock of view 563 in the first phase, signed up to 565.
struct Whole {
    sealed: Sealed,
    commit: Block,
    middle: Block,
    top: Block,
    lock: QuorumCertificate,
}

fn whole() -> Whole {
    let sealed = Sealed::new();
    let commit = block(10, B256::repeat_byte(9), 547, 0);
    let middle = block(11, commit.hash, 560, 1);
    let top = block(12, middle.hash, 563, ME);
    let committed = qc(547, commit.hash, Domain::Commit);
    let lock = qc(563, top.hash, Domain::Prepare);
    sealed.enter(547);
    sealed.vote(547, &committed);
    sealed.enter(564);
    sealed.vote(563, &lock);
    sealed.checkpoint(548, &committed, &committed);
    for block in [&commit, &middle, &top] {
        sealed.journal(block);
    }
    sealed.enter(565);
    sealed.timeout(565, &lock);
    Whole { sealed, commit, middle, top, lock }
}

fn read(exported: &Exported) -> Handover {
    Handover::read(&exported.path).expect("read")
}

/// The written JSON after `change`, with a checksum that is right again.
fn changed(exported: &Exported, change: impl FnOnce(&mut Value)) -> Result<Handover, HandoverError> {
    let mut value: Value = serde_json::from_slice(&std::fs::read(&exported.path).expect("json")).expect("json");
    change(&mut value);
    value["checksum"] = json!(super::format::checksum(&value)?.to_string());
    std::fs::write(&exported.path, serde_json::to_vec(&value).expect("json")).expect("write");
    Handover::read(&exported.path)
}

#[test]
fn a_whole_directory_round_trips() {
    let whole = whole();
    let exported = whole.sealed.export().expect("export");
    assert!(exported.notes.iter().all(|note| note.contains("other users")), "{:?}", exported.notes);
    let handover = read(&exported);
    assert_eq!(handover.file, exported.file);
    assert_eq!(handover.file.signed_up_to, 565);
    assert_eq!(
        handover.file.signed_parts,
        format::SignedParts { vote: Some(565), commit_vote: Some(565), timeout: None, proposal: Some(563), floor: None, entered: Some(565) }
    );
    let verified = handover.verify(&member()).expect("verified");
    let names: Vec<(&str, bool)> = handover.file.records.iter().map(|record| (record.name.as_str(), record.len.is_some())).collect();
    assert_eq!(names.len(), crate::persistence::RECORD_FILES.len(), "each record is named, there or not: {names:?}");
    assert!(names.contains(&(LOG, true)) && names.contains(&("vote-floor.bin", true)));
    assert_eq!((verified.signed_up_to, verified.domain, &verified.lock), (565, Domain::Prepare, &whole.lock));
    let hashes: Vec<B256> = verified.blocks.iter().map(|block| block.hash).collect();
    assert_eq!(hashes, [whole.middle.hash, whole.top.hash], "above the commit, up to the lock");
    for (entry, block) in verified.blocks.iter().zip([&whole.middle, &whole.top]) {
        let handed = handover.block(&member(), entry).expect("a block");
        assert_eq!((handed.number, handed.parent, &handed.body), (block.number, block.parent, &block.body));
    }
    let mode = |path: &Path| std::fs::metadata(path).expect("meta").permissions().mode() & 0o777;
    assert_eq!((mode(&whole.sealed.out()), mode(&exported.path)), (0o700, 0o600));
    second_look(&handover, &whole.sealed.dir).expect("unchanged");
}

/// The directory of a real engine: a vote, a commit vote, a Timeout.
#[test]
fn a_directory_an_engine_wrote_round_trips() {
    let sealed = Sealed::new();
    let (tx, _rx) = tokio::sync::mpsc::channel(4096);
    let member = member();
    let store = sealed.store();
    store.floor_start(Some(0), ElHead::GENESIS).expect("a new key");
    let mut engine = ConsensusEngine::with_epoch_manager_and_vote_log(
        ME,
        keys()[ME as usize].clone(),
        EpochManager::new(member.validators.clone()),
        60_000,
        120_000,
        tx,
        Arc::new(store.vote_log().expect("log")),
    );
    engine.enable_h2_v4_signing(member.identity);
    engine.set_vote_floor(0).expect("floor");
    let view = engine.current_view();
    let leader = engine.leader_public_key_for_view(view).expect("a leader");
    let proposer = keys().iter().position(|key| key.public_key() == leader).expect("in the set") as u32;
    assert_ne!(proposer, ME);
    let first = block(1, GENESIS, view, proposer);
    let message = member.signing.proposal_message(view, first.hash, &None);
    engine
        .process_event(ConsensusEvent::Message(ConsensusMessage::Proposal(Proposal {
            view,
            block_hash: first.hash,
            justify_qc: QuorumCertificate::genesis(),
            proposer,
            signature: member.signing.sign(&keys()[proposer as usize], &message),
            prepare_qc: None,
            tx_root_hash: None,
            validator_changes: None,
        })))
        .expect("proposal");
    engine.remember_parent(first.hash, GENESIS);
    engine.remember_header_view(first.hash, view);
    engine.process_event(ConsensusEvent::BlockImported(first.hash)).expect("import");
    sealed.journal(&first);
    engine.process_event(ConsensusEvent::BlockDurable(first.hash)).expect("durable");
    let lock = qc(view, first.hash, Domain::Prepare);
    let prepared = PrepareQC { view, block_hash: first.hash, qc: lock.clone() };
    engine.process_event(ConsensusEvent::Message(ConsensusMessage::PrepareQC(prepared))).expect("the first phase");
    assert_eq!((engine.last_voted_view(), engine.last_commit_voted_view()), (view, view), "voted twice");
    engine.on_timeout().expect("a timeout");

    assert!(matches!(sealed.export(), Err(HandoverError::InUse { .. })), "the engine still holds its log");
    drop(engine);
    drop(store);
    let exported = sealed.export().expect("export");
    let verified = read(&exported).verify(&member).expect("verified");
    assert_eq!((verified.signed_up_to, verified.lock, verified.domain), (view, lock, Domain::Prepare));
    assert_eq!(verified.blocks.len(), 1);
    assert_eq!(exported.file.signed_parts.floor, Some(0));
}

/// Nothing that is in the sealed directory changes, and no key file is opened.
#[test]
fn an_export_reads_marks_the_directory_and_opens_no_key() {
    let whole = whole();
    let secret = whole.sealed.dir.join("bls.key");
    std::fs::write(&secret, "5ec4e7").expect("key");
    std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o000)).expect("mode");
    // What a crash left behind is not cleaned up either.
    std::fs::write(whole.sealed.dir.join(JOURNAL_DIR).join("00000000000000000013-ab.tmp"), b"half").expect("tmp");
    let mut before = tree(&whole.sealed.dir);
    let exported = whole.sealed.export();
    let looked = exported.as_ref().map(|exported| second_look(&read(exported), &whole.sealed.dir));
    let mut after = tree(&whole.sealed.dir);
    assert!(matches!(looked, Ok(Ok(_))), "{exported:?}");
    // The two names that are new are the marks.
    for mark in [MARK, FLOOR] {
        assert!(after.remove(&whole.sealed.dir.join(mark)).is_some(), "{mark}");
    }
    for tree in [&mut before, &mut after] {
        tree.remove(&whole.sealed.dir).expect("the directory itself");
    }
    assert_eq!(after, before);
    for entry in std::fs::read_dir(whole.sealed.out()).expect("out") {
        let bytes = std::fs::read(entry.expect("entry").path()).expect("bytes");
        assert!(!bytes.windows(6).any(|part| part == b"5ec4e7"));
    }
}

#[test]
fn a_directory_in_use_is_refused() {
    let whole = whole();
    let sealed = &whole.sealed;
    let open = std::fs::File::open(sealed.dir.join(LOG)).expect("open");
    let err = sealed.refused();
    assert!(matches!(&err, HandoverError::InUse { holders, .. } if holders.contains(&format!("pid {}", std::process::id()))), "{err}");
    drop(open);

    // A member that is starting has nothing open yet, but names the directory.
    // It also counts behind a `=` and through a link.
    let link = sealed.root.path().join("link");
    std::os::unix::fs::symlink(&sealed.dir, &link).expect("link");
    for arg in [sealed.dir.display().to_string(), format!("--datadir={}", link.display())] {
        let mut child = std::process::Command::new("sh")
            .args(["-c", "echo up; read x", "sh", &arg])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .expect("sh");
        // Its line is there only after it was executed.
        let mut up = [0u8; 3];
        std::io::Read::read_exact(child.stdout.as_mut().expect("stdout"), &mut up).expect("up");
        let err = sealed.refused();
        assert!(matches!(&err, HandoverError::InUse { holders, .. } if holders.contains("argument")), "{err}");
        drop(child.stdin.take());
        child.wait().expect("ended");
    }
    let mut child = std::process::Command::new("sh")
        .args(["-c", "echo up; read x"])
        .current_dir(&sealed.dir)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .expect("sh");
    let mut up = [0u8; 3];
    std::io::Read::read_exact(child.stdout.as_mut().expect("stdout"), &mut up).expect("up");
    let err = sealed.refused();
    assert!(matches!(&err, HandoverError::InUse { holders, .. } if holders.contains("works in it")), "{err}");
    drop(child.stdin.take());
    child.wait().expect("ended");

    let exported = sealed.export().expect("nobody uses it");
    let _open = std::fs::File::open(sealed.dir.join(LOG)).expect("open");
    assert!(matches!(second_look(&read(&exported), &sealed.dir), Err(HandoverError::InUse { .. })));
}

/// An argument like `/dev/fd/3` means a descriptor of the process that has it,
/// not the one with that number in this process.
#[test]
fn an_argument_that_means_its_own_process_is_looked_up_there() {
    let whole = whole();
    let dir = &whole.sealed.dir;
    let (above, name) = (dir.parent().expect("above"), dir.file_name().expect("a name").to_str().expect("text"));
    let held = n42_h2_consensus::dir_lock::DirLock::take(dir).expect("held");
    let child = |arg: &str, cwd: &Path, stderr: std::process::Stdio| {
        let mut child = std::process::Command::new("sh")
            .args(["-c", "echo up; read x", "sh", arg])
            .current_dir(cwd)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(stderr)
            .spawn()
            .expect("sh");
        let mut up = [0u8; 3];
        std::io::Read::read_exact(child.stdout.as_mut().expect("stdout"), &mut up).expect("up");
        let looked = holders::check_unused(dir, Some(&held));
        drop(child.stdin.take());
        child.wait().expect("ended");
        looked
    };
    let null = std::process::Stdio::null;
    for fd in held.descriptors() {
        for arg in [format!("/dev/fd/{fd}"), format!("--log=/dev//fd/{fd}"), format!("/proc/self/fd/{fd}"), format!("/proc/thread-self/fd/{fd}")] {
            child(&arg, Path::new("/"), null()).unwrap_or_else(|err| panic!("{arg}: {err}"));
        }
    }
    // The same directory by such a name, where that process does have it.
    let stands = |arg: &str, cwd: &Path, stderr: std::process::Stdio| {
        let looked = child(arg, cwd, stderr);
        assert!(matches!(&looked, Err(HandoverError::InUse { holders, .. }) if holders.contains("argument")), "{arg}: {looked:?}");
    };
    let open = || std::process::Stdio::from(std::fs::File::open(dir).expect("open"));
    for arg in ["/dev/fd/2", "/dev/stderr", "/proc/self/fd/2", "--datadir=/proc/thread-self/fd/2"] {
        stands(arg, Path::new("/"), open());
    }
    stands(&format!("/proc/self/cwd/{name}"), above, null());
    stands(&format!("/proc/self/root{}", dir.canonicalize().expect("whole").display()), Path::new("/"), null());
}

/// Another user's directory: the processes that use it cannot be seen.
#[test]
fn a_directory_of_another_user_is_refused() {
    // SAFETY: geteuid only reads the caller's credentials and cannot fail.
    if unsafe { libc::geteuid() } != 0 {
        assert!(matches!(holders::check_unused(Path::new("/"), None), Err(HandoverError::NotOwner { owner: 0, .. })));
    }
}

/// A chain of more blocks than a file may name.
#[test]
fn more_blocks_than_the_limit_give_a_part() {
    for (count, whole) in [(MAX_BLOCKS as u64, true), (MAX_BLOCKS as u64 + 1, false)] {
        let sealed = Sealed::new();
        let mut parent = GENESIS;
        for at in 1..=count {
            let next = block(at, parent, at, 0);
            sealed.journal(&next);
            parent = next.hash;
        }
        sealed.enter(count + 1);
        sealed.vote(count + 1, &qc(count, parent, Domain::Prepare));
        // Past the limit the file holds the part that ends in the lock's block.
        let exported = sealed.export().expect("export");
        let file = &exported.file;
        assert_eq!((file.blocks.len(), file.lock_block), (MAX_BLOCKS, LockBlock::InFile));
        assert_eq!(file.blocks.last().expect("a block").hash, parent);
        assert_eq!(file.chain, if whole { ChainPart::Whole } else { ChainPart::Part });
        assert_eq!(exported.notes.iter().any(|note| note.contains("more than")), !whole);
        assert!(file.commit.is_none());
        read(&exported).verify(&member()).expect("verified");
    }
}

#[test]
fn the_output_is_new_and_outside_the_sealed_directory() {
    let whole = whole();
    let sealed = &whole.sealed;
    let into = |out: &Path| export(&sealed.dir, out, &member(), &sealed.logs(), 0);
    let before = tree(&sealed.dir);
    assert!(into(&sealed.dir.join("out")).is_err());
    assert!(into(&sealed.dir.join(JOURNAL_DIR).join("out")).is_err());
    assert_eq!(tree(&sealed.dir), before);
    std::fs::create_dir(sealed.out()).expect("dir");
    std::fs::write(sealed.out().join("mine"), "x").expect("file");
    assert!(sealed.export().is_err(), "nothing is written over");
    assert!(sealed.out().join("mine").exists(), "nor removed");
}

/// S is the highest of all stores, whichever holds it.
#[test]
fn s_is_the_maximum_over_all_stores() {
    // A Timeout alone, above the vote and the view entered.
    let whole_ = whole();
    whole_.sealed.timeout(570, &whole_.lock);
    assert_eq!(whole_.sealed.export().expect("export").file.signed_up_to, 570);

    // A Timeout is all the record ever held.
    let sealed = Sealed::new();
    let top = block(5, B256::repeat_byte(4), 20, 0);
    sealed.timeout(25, &qc(20, top.hash, Domain::Prepare));
    let exported = sealed.export().expect("export");
    assert_eq!(exported.file.signed_up_to, 25);
    assert!(exported.file.blocks.is_empty());
    assert_eq!((exported.file.lock_block, exported.file.chain), (LockBlock::Missing, ChainPart::Part));
    read(&exported).verify(&member()).expect("a file without the lock's block is a file");
    assert!(exported.notes.iter().any(|note| note.contains("not in the block journal")), "{:?}", exported.notes);

    // A lock above the checkpoint's commit and above every vote.
    let whole_ = whole();
    let lock = qc(590, B256::repeat_byte(6), Domain::Prepare);
    whole_.sealed.store().vote_log().expect("log").record_lock(&lock).expect("lock");
    let exported = whole_.sealed.export().expect("export");
    assert_eq!((exported.file.signed_up_to, exported.file.commit.as_ref().map(|commit| commit.view)), (590, Some(547)));
    let verified = read(&exported).verify(&member()).expect("verified");
    assert!(verified.check_floor(&member(), 590).is_err());
    verified.check_floor(&member(), 591).expect("VAT(590)");

    // The last view entered.
    let whole_ = whole();
    whole_.sealed.enter(580);
    let exported = whole_.sealed.export().expect("export");
    assert_eq!((exported.file.signed_up_to, exported.file.signed_parts.entered), (580, Some(580)));

    // A view only the checkpoint holds, the vote log being of a build that
    // recorded no view.
    let sealed = Sealed::new();
    let lock = qc(20, top.hash, Domain::Prepare);
    sealed.vote(21, &lock);
    sealed.checkpoint(33, &lock, &QuorumCertificate::genesis());
    assert_eq!(sealed.export().expect("export").file.signed_up_to, 33);

    // The committed-head marker's certificate: it is written before the
    // checkpoint.
    let whole_ = whole();
    whole_.sealed.marker(&qc(577, B256::repeat_byte(5), Domain::Commit), None);
    assert_eq!(whole_.sealed.export().expect("export").file.signed_up_to, 577);
}

/// A proposal that went out without a vote of its own: its view is recorded
/// before the seal, and counts. A sealed block the record does not know
/// shows an older record.
#[test]
fn a_released_proposal_counts() {
    let whole_ = whole();
    let own = block(13, whole_.top.hash, 566, ME);
    whole_.sealed.enter(566);
    whole_.sealed.vote(566, &whole_.lock);
    whole_.sealed.journal(&own);
    let file = whole_.sealed.export().expect("export").file;
    assert_eq!((file.signed_up_to, file.signed_parts.proposal), (566, Some(566)));

    let whole_ = whole();
    whole_.sealed.enter(566);
    whole_.sealed.journal(&own);
    let err = whole_.sealed.refused();
    assert!(matches!(&err, HandoverError::NotWhole(why) if why.contains("seal")), "{err}");
}

#[test]
fn the_higher_lock_of_the_two_stores_counts() {
    // In the vote record: `whole` has the checkpoint's lock at 547.
    assert_eq!(whole().sealed.export().expect("export").file.lock.view, 563);

    // In the checkpoint.
    let whole_ = whole();
    let next = block(13, whole_.top.hash, 564, 1);
    whole_.sealed.journal(&next);
    let higher = qc(564, next.hash, Domain::Prepare);
    whole_.sealed.checkpoint(565, &higher, &qc(547, whole_.commit.hash, Domain::Commit));
    let file = whole_.sealed.export().expect("export").file;
    assert_eq!((file.lock.view, file.blocks.len()), (564, 3));

    // Two blocks in one view: neither is taken.
    let whole_ = whole();
    let other = block(12, whole_.middle.hash, 562, 1);
    let commit = qc(547, whole_.commit.hash, Domain::Commit);
    whole_.sealed.checkpoint(565, &qc(563, other.hash, Domain::Prepare), &commit);
    assert!(matches!(whole_.sealed.refused(), HandoverError::NotWhole(why) if why.contains("two blocks")));
}

/// A lock that does not verify is damage: the other store's lower one is not
/// taken for it.
#[test]
fn a_lock_that_does_not_verify_is_refused() {
    let mut forged = qc(564, B256::repeat_byte(3), Domain::Prepare);
    forged.view = 565;
    let whole_ = whole();
    whole_.sealed.vote(565, &forged);
    assert!(matches!(whole_.sealed.refused(), HandoverError::QcDoesNotVerify { view: 565, .. }));

    // Nor is a lower one passed over.
    let whole_ = whole();
    let mut forged = qc(500, B256::repeat_byte(3), Domain::Prepare);
    forged.view = 501;
    whole_.sealed.checkpoint(565, &forged, &qc(547, whole_.commit.hash, Domain::Commit));
    assert!(matches!(whole_.sealed.refused(), HandoverError::QcDoesNotVerify { view: 501, .. }));

    // A "commit" that is a first-phase certificate.
    let whole_ = whole();
    whole_.sealed.checkpoint(565, &whole_.lock, &qc(547, whole_.commit.hash, Domain::Prepare));
    assert!(matches!(whole_.sealed.refused(), HandoverError::NotWhole(_)));

    // No lock at all.
    let sealed = Sealed::new();
    sealed.timeout(4, &QuorumCertificate::genesis());
    assert!(matches!(sealed.refused(), HandoverError::NoLock));
}

/// A lock in the commit domain that no record names as a commit keeps its
/// blocks; one on the committed block itself needs none.
#[test]
fn a_committed_lock_needs_no_blocks() {
    let whole_ = whole();
    let lock = qc(564, whole_.top.hash, Domain::Commit);
    whole_.sealed.vote(565, &lock);
    let exported = whole_.sealed.export().expect("export");
    let file = &exported.file;
    assert_eq!((file.lock.domain, file.lock.view, file.blocks.len()), (Domain::Commit, 564, 2));
    assert_eq!(read(&exported).verify(&member()).expect("verified").domain, Domain::Commit);

    let whole_ = whole();
    whole_.sealed.vote(565, &lock);
    whole_.sealed.checkpoint(565, &lock, &lock);
    let exported = whole_.sealed.export().expect("export");
    let file = &exported.file;
    assert_eq!((file.lock_block, file.chain, file.blocks.len()), (LockBlock::Committed, ChainPart::Whole, 0));
    let verified = read(&exported).verify(&member()).expect("verified");
    assert_eq!(verified.commit, Some(super::verify::Commit { qc: lock, height: Some(12) }));
}

/// L comes from the stored locks, the commits and the entry certificates, the
/// highest view of all; at one view the stored lock stays.
#[test]
fn the_lock_is_the_highest_of_locks_commits_and_entry_certificates() {
    // An entry certificate above both, its block held or not.
    let held = block(13, whole().top.hash, 566, 1);
    for journalled in [true, false] {
        let whole_ = whole();
        if journalled {
            whole_.sealed.journal(&held);
        }
        whole_.sealed.enter_by(&qc(566, held.hash, Domain::Prepare));
        let exported = whole_.sealed.export().expect("export");
        let file = &exported.file;
        assert_eq!((file.lock.view, file.lock.domain, file.signed_up_to), (566, Domain::Prepare, 567));
        let place = if journalled { (LockBlock::InFile, ChainPart::Whole) } else { (LockBlock::Missing, ChainPart::Part) };
        assert_eq!((file.lock_block, file.chain, file.blocks.len()), (place.0, place.1, if journalled { 3 } else { 0 }));
        assert_eq!(file.commit.as_ref().map(|commit| (commit.view, commit.height)), Some((547, Some(10))));
        read(&exported).verify(&member()).expect("verified");
    }
    // It has to verify, whatever its view.
    let whole_ = whole();
    let mut forged = qc(560, whole_.middle.hash, Domain::Prepare);
    forged.view = 566;
    whole_.sealed.enter_by(&forged);
    assert!(matches!(whole_.sealed.refused(), HandoverError::QcDoesNotVerify { view: 566, .. }));

    // A commit above the lock, and one of the lock's own view.
    let whole_ = whole();
    whole_.sealed.checkpoint(565, &whole_.lock, &qc(564, whole_.top.hash, Domain::Commit));
    let file = whole_.sealed.export().expect("export").file;
    assert_eq!((file.lock.view, file.lock.domain), (564, Domain::Commit));
    let whole_ = whole();
    whole_.sealed.checkpoint(565, &whole_.lock, &qc(563, whole_.top.hash, Domain::Commit));
    let file = whole_.sealed.export().expect("export").file;
    assert_eq!((file.lock.view, file.lock.domain, file.lock_block), (563, Domain::Prepare, LockBlock::Committed));

    // Two blocks of one view, whichever records name them.
    let other = B256::repeat_byte(0x33);
    let whole_ = whole();
    whole_.sealed.enter_by(&qc(563, other, Domain::Prepare));
    assert!(matches!(whole_.sealed.refused(), HandoverError::NotWhole(why) if why.contains("two blocks")));
    let whole_ = whole();
    whole_.sealed.marker(&qc(563, other, Domain::Commit), None);
    assert!(matches!(whole_.sealed.refused(), HandoverError::NotWhole(why) if why.contains("two blocks")));
}

/// A lock of a later view on the committed block itself, certified there again:
/// `committed`, by the hash alone. The writer and the reader take it.
#[test]
fn a_later_lock_on_the_committed_block_needs_no_blocks() {
    for domain in [Domain::Prepare, Domain::Commit] {
        let whole_ = whole();
        let commit = qc(563, whole_.top.hash, Domain::Commit);
        let lock = qc(566, whole_.top.hash, domain);
        whole_.sealed.checkpoint(565, &whole_.lock, &commit);
        whole_.sealed.marker(&commit, Some(12));
        whole_.sealed.vote(567, &lock);
        let exported = whole_.sealed.export().expect("export");
        let file = &exported.file;
        assert_eq!((file.lock_block, file.chain, file.blocks.len()), (LockBlock::Committed, ChainPart::Whole, 0));
        assert_eq!((file.lock.view, file.commit.as_ref().map(|commit| commit.view)), (566, Some(563)));
        let verified = read(&exported).verify(&member()).expect("verified");
        assert_eq!((verified.lock, verified.domain), (lock, domain));
        // It cannot be said to be missing, nor the other way round.
        let err = changed(&exported, |value| {
            value["lock_block"] = json!("missing");
            value["chain"] = json!("part");
        });
        assert!(err.expect("the form is right").verify(&member()).is_err());
    }
}

/// The commit in the file is the one whose place is known: the marker's, or
/// the checkpoint's where the journal joins it to the marker's. Another one
/// counts for S and L.
#[test]
fn a_commit_without_its_place_is_not_the_known_one() {
    let base = whole();
    let later = block(13, base.top.hash, 570, 1);
    let commit = qc(570, later.hash, Domain::Commit);
    let marked = qc(547, base.commit.hash, Domain::Commit);
    for joined in [true, false] {
        let whole_ = whole();
        whole_.sealed.marker(&marked, Some(10));
        whole_.sealed.enter(571);
        whole_.sealed.checkpoint(571, &whole_.lock, &commit);
        if joined {
            whole_.sealed.journal(&later);
        }
        let exported = whole_.sealed.export().expect("export");
        let file = &exported.file;
        assert_eq!((file.lock.view, file.lock.domain, file.signed_up_to), (570, Domain::Commit, 571));
        let known = file.commit.as_ref().map(|commit| (commit.view, commit.height));
        let place = (file.lock_block, file.chain, file.blocks.len());
        if joined {
            assert_eq!((known, place), (Some((570, Some(13))), (LockBlock::Committed, ChainPart::Whole, 0)));
        } else {
            assert_eq!((known, place), (Some((547, Some(10))), (LockBlock::Missing, ChainPart::Part, 0)));
        }
        read(&exported).verify(&member()).expect("verified");
    }
    // The block is there and a parent is not: a part, above the marker's.
    let whole_ = whole();
    let high = block(14, later.hash, 571, 1);
    whole_.sealed.marker(&marked, Some(10));
    whole_.sealed.enter(572);
    whole_.sealed.checkpoint(572, &whole_.lock, &qc(571, high.hash, Domain::Commit));
    whole_.sealed.journal(&high);
    let exported = whole_.sealed.export().expect("export");
    let file = &exported.file;
    assert_eq!((file.commit.as_ref().map(|commit| commit.view), file.blocks.len()), (Some(547), 1));
    assert_eq!((file.lock_block, file.chain), (LockBlock::InFile, ChainPart::Part));

    // Without a marker the checkpoint's is the known one. Its height is
    // unknown where its block is not there.
    let whole_ = whole();
    whole_.sealed.enter(571);
    whole_.sealed.checkpoint(571, &whole_.lock, &commit);
    let file = whole_.sealed.export().expect("export").file;
    assert_eq!(file.commit.map(|commit| (commit.view, commit.height)), Some((570, None)));
}

/// The commit of a file is checked like the lock.
#[test]
fn a_commit_that_does_not_fit_is_refused() {
    let whole = whole();
    let exported = whole.sealed.export().expect("export");
    let original = std::fs::read(&exported.path).expect("json");
    let refused = |change: &dyn Fn(&mut Value)| {
        std::fs::write(&exported.path, &original).expect("restore");
        changed(&exported, change).expect("the form is right").verify(&member()).expect_err("refused").to_string()
    };
    let entry = |qc: &QuorumCertificate, height: Option<u64>| {
        json!({ "hash": qc.block_hash, "height": height, "view": qc.view, "qc": encode_qc(qc).expect("encode") })
    };
    let (commit, top) = (whole.commit.hash, whole.top.hash);
    let put = |qc: QuorumCertificate, height| refused(&|value: &mut Value| value["commit"] = entry(&qc, height));
    assert!(put(qc(547, commit, Domain::Prepare), Some(10)).contains("no commit certificate"));
    assert!(put(qc(564, commit, Domain::Commit), Some(10)).contains("above the lock's"));
    assert!(put(qc(563, commit, Domain::Commit), Some(10)).contains("two certified blocks"));
    assert!(put(qc(560, top, Domain::Commit), Some(12)).contains("lock_block"));
    assert!(put(qc(547, B256::repeat_byte(1), Domain::Commit), Some(10)).contains("does not begin above"));
    assert!(put(qc(547, commit, Domain::Commit), Some(9)).contains("does not follow"));
    assert!(put(qc(547, commit, Domain::Commit), Some(11)).contains("not above the commit's"));
    assert!(refused(&|value| value["commit"]["view"] = json!(546)).contains("not as the file says"));
    assert!(refused(&|value| value["commit"] = Value::Null).contains("does not begin above"));
    assert!(refused(&|value| value["epoch"] = json!(1)).contains("the epoch"));
    // An unknown height is taken.
    std::fs::write(&exported.path, &original).expect("restore");
    let file = changed(&exported, |value| value["commit"]["height"] = Value::Null).expect("the form is right");
    file.verify(&member()).expect("verified");
}

/// The hash of the set is over fixed bytes, the epoch by the genesis.
#[test]
fn the_set_and_the_epoch_are_named() {
    let mut member = member();
    let mut bytes = b"n42-validator-set-v1".to_vec();
    bytes.extend(1143u64.to_be_bytes());
    bytes.extend(GENESIS);
    bytes.extend(4u32.to_be_bytes());
    for key in keys() {
        bytes.extend(key.public_key().to_bytes());
    }
    assert_eq!(member.validator_set_hash(), sha256(&bytes));
    assert_eq!(member.epoch(563), 0);
    member.epoch_length = 200;
    let epochs: Vec<u64> = [0, 1, 200, 201, 563].into_iter().map(|view| member.epoch(view)).collect();
    assert_eq!(epochs, [0, 0, 0, 1, 2]);
}

#[test]
fn a_lock_beside_the_committed_chain_is_refused() {
    let whole_ = whole();
    let other = block(10, B256::repeat_byte(9), 548, 1);
    let fork = block(11, other.hash, 564, 1);
    whole_.sealed.journal(&other);
    whole_.sealed.journal(&fork);
    whole_.sealed.vote(565, &qc(564, fork.hash, Domain::Prepare));
    let err = whole_.sealed.refused();
    assert!(err.to_string().contains("safety violation"), "{err}");
}

/// No record, an empty one, a cut one, a damaged one: refused each time.
#[test]
fn a_record_that_is_not_whole_is_refused() {
    type Damage = fn(&Path);
    fn edit(path: &Path, change: impl FnOnce(&mut Vec<u8>)) {
        let mut bytes = std::fs::read(path).expect("read");
        change(&mut bytes);
        std::fs::write(path, bytes).expect("write");
    }
    /// Where the view extension begins: behind the record and its checksum.
    fn extension(log: &[u8]) -> usize {
        24 + u32::from_le_bytes(log[16..20].try_into().expect("4 bytes")) as usize
    }
    let damages: [(&str, Damage); 9] = [
        ("the log is gone", |dir| std::fs::remove_file(dir.join(LOG)).expect("remove")),
        ("the log is cut", |dir| std::fs::write(dir.join(LOG), b"").expect("cut")),
        ("the log is a new one", |dir| {
            std::fs::remove_file(dir.join(LOG)).expect("remove");
            drop(crate::persistence::FileVoteLog::open(dir.join(LOG)).expect("a new log"));
        }),
        ("a view is damaged", |dir| edit(&dir.join(LOG), |bytes| bytes[0] ^= 1)),
        ("the view entered is damaged", |dir| {
            edit(&dir.join(LOG), |bytes| {
                let at = extension(bytes) + 8;
                bytes[at] ^= 1;
            });
        }),
        ("the magic of the view entered is damaged", |dir| {
            edit(&dir.join(LOG), |bytes| {
                let at = extension(bytes);
                bytes[at] ^= 1;
            });
        }),
        ("an entry slot is damaged", |dir| {
            edit(&dir.join(LOG), |bytes| {
                bytes.resize(4096 + 64, 0);
                bytes[4100] = 7;
            });
        }),
        ("the checkpoint is damaged", |dir| edit(&dir.join(CHECKPOINT), |bytes| bytes[0] = b'x')),
        ("a journalled block is damaged", |dir| {
            let file = std::fs::read_dir(dir.join(JOURNAL_DIR)).expect("journal").next().expect("a block").expect("entry");
            edit(&file.path(), |bytes| bytes[0] ^= 1);
        }),
    ];
    for (what, damage) in damages {
        let whole = whole();
        damage(&whole.sealed.dir);
        let err = whole.sealed.refused();
        assert!(matches!(err, HandoverError::Store(_) | HandoverError::NotWhole(_)), "{what}: {err}");
    }
    // A block that is not on the way to the lock: its view may be the highest.
    let whole_ = whole();
    std::fs::write(whole_.sealed.dir.join(JOURNAL_DIR).join(format!("{:020}-{:x}.blk", 13, B256::repeat_byte(7))), b"x").expect("block");
    assert!(matches!(whole_.sealed.refused(), HandoverError::NotWhole(why) if why.contains("cannot be read")));
    let whole = whole();
    std::fs::write(whole.sealed.dir.join("committed-head.bin"), b"x").expect("marker");
    assert!(matches!(whole.sealed.refused(), HandoverError::NotWhole(_)));
    assert!(matches!(Sealed::new().refused(), HandoverError::NotWhole(_)), "an empty directory");
}

/// An older vote log put back beside newer files.
#[test]
fn an_older_vote_log_is_refused() {
    let whole = whole();
    let old = std::fs::read(whole.sealed.dir.join(LOG)).expect("log");
    whole.sealed.enter(600);
    whole.sealed.checkpoint(600, &whole.lock, &qc(547, whole.commit.hash, Domain::Commit));
    std::fs::write(whole.sealed.dir.join(LOG), old).expect("put back");
    let err = whole.sealed.refused();
    assert!(matches!(&err, HandoverError::NotWhole(why) if why.contains("older")), "{err}");
}

/// A record without a signature of this key is no proof that there was none.
/// The writer names the way out, and a reader takes no such file.
#[test]
fn a_record_without_a_signature_is_refused() {
    let whole = whole();
    let sealed = Sealed::new();
    sealed.enter_by(&whole.lock);
    sealed.checkpoint(564, &whole.lock, &qc(547, whole.commit.hash, Domain::Commit));
    for block in [&whole.commit, &whole.middle] {
        sealed.journal(block);
    }
    let err = sealed.refused();
    assert!(matches!(err, HandoverError::NoSignature) && err.to_string().contains("new, empty directory with a vote floor"), "{err}");
    // A floor in force is none either.
    let floored = Sealed::new();
    floored.store().floor_start(Some(500), ElHead::GENESIS).expect("a floor");
    floored.enter_by(&whole.lock);
    floored.checkpoint(564, &whole.lock, &qc(547, whole.commit.hash, Domain::Commit));
    assert!(matches!(floored.refused(), HandoverError::NoSignature));
    // The first one is enough.
    sealed.vote(565, &whole.lock);
    let parts = sealed.export().expect("export").file.signed_parts;
    assert_eq!((parts.vote, parts.commit_vote, parts.proposal), (Some(565), None, None));

    let exported = whole.sealed.export().expect("export");
    let err = changed(&exported, |value| value["signed_up_to"] = json!(0)).expect_err("refused");
    assert!(matches!(&err, HandoverError::Format(why) if why.contains("signed_up_to is 0")), "{err}");
}

/// The parts name what each store says, also where S comes from another one.
#[test]
fn the_parts_are_those_of_the_stores() {
    // Another member's block above the own one is no proposal of this one.
    let whole_ = whole();
    whole_.sealed.journal(&block(13, whole_.top.hash, 564, 1));
    assert_eq!(whole_.sealed.export().expect("export").file.signed_parts.proposal, Some(563));
    // Votes that the checkpoint alone names, below a floor in force.
    let sealed = Sealed::new();
    sealed.store().floor_start(Some(600), ElHead::GENESIS).expect("a floor");
    sealed.vote(5, &QuorumCertificate::genesis());
    sealed.enter(602);
    sealed
        .store()
        .save(&ConsensusCheckpoint {
            view: 602,
            locked_qc: qc(601, whole_.top.hash, Domain::Prepare),
            last_committed_qc: QuorumCertificate::genesis(),
            consecutive_timeouts: 0,
            last_voted_view: 590,
            last_commit_voted_view: 580,
        })
        .expect("checkpoint");
    let parts = sealed.export().expect("export").file.signed_parts;
    assert_eq!((parts.vote, parts.commit_vote, parts.floor), (Some(590), Some(580), Some(600)));
}

/// The marker's certificate is the one of the marker's block, and a journalled
/// block has the number the journal gives it.
#[test]
fn records_that_name_another_block_are_refused() {
    let whole_ = whole();
    let commit = qc(547, whole_.commit.hash, Domain::Commit);
    let marker = Marker { hash: whole_.middle.hash, height: Some(11), qc: encode_qc(&commit).expect("encode").to_vec() };
    committed_head_marker::write(&committed_head_marker::marker_path(&whole_.sealed.dir), &marker).expect("marker");
    assert!(matches!(whole_.sealed.refused(), HandoverError::NotWhole(why) if why.contains("another block")));

    let whole_ = whole();
    let next = block(13, whole_.top.hash, 564, 1);
    let lock = qc(564, next.hash, Domain::Prepare);
    whole_.sealed.journal(&Block { number: 14, ..next });
    whole_.sealed.vote(565, &lock);
    let err = whole_.sealed.refused();
    assert!(matches!(&err, HandoverError::Block { reason, .. } if reason.contains("another number")), "{err}");
}

/// The certificate inside a TC that a view was entered by counts for L.
#[test]
fn the_certificate_inside_a_tc_counts() {
    let whole = whole();
    let high_qc = qc(566, whole.top.hash, Domain::Prepare);
    let tc = n42_h2_primitives::consensus::TimeoutCertificate {
        view: 568,
        aggregate_signature: high_qc.aggregate_signature.clone(),
        signers: high_qc.signers.clone(),
        high_qc,
    };
    whole.sealed.store().vote_log().expect("log").record_view_entry(569, &EntryCertificate::Tc(tc)).expect("entry");
    assert_eq!(whole.sealed.export().expect("export").file.lock.view, 566);
}

/// Runs an export whose log is a pipe, and `meanwhile` once the export reads
/// it: after the first look at the directory, before the second.
fn export_and_meanwhile(sealed: &Sealed, meanwhile: impl FnOnce() + Send) -> (Result<Exported, HandoverError>, bool) {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let pipe = sealed.root.path().join("pipe.log");
    let name = std::ffi::CString::new(pipe.to_str().expect("a path")).expect("a name");
    // SAFETY: `name` is a valid C string for the whole call.
    assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
    let done = std::sync::atomic::AtomicBool::new(false);
    let read = std::sync::atomic::AtomicBool::new(false);
    let result = std::thread::scope(|scope| {
        scope.spawn(|| {
            // Opens only while somebody reads it.
            let open = || std::fs::OpenOptions::new().write(true).custom_flags(libc::O_NONBLOCK).open(&pipe);
            while !done.load(std::sync::atomic::Ordering::SeqCst) {
                if let Ok(mut log) = open() {
                    read.store(true, std::sync::atomic::Ordering::SeqCst);
                    meanwhile();
                    let lines = format!("validator    : index {ME} of 4 (f = 1)\nstate        : /x, fresh\n");
                    return log.write_all(lines.as_bytes()).expect("the log");
                }
                std::thread::sleep(std::time::Duration::from_millis(2));
            }
        });
        let result = export(&sealed.dir, &sealed.out(), &member(), std::slice::from_ref(&pipe), 0);
        done.store(true, std::sync::atomic::Ordering::SeqCst);
        result
    });
    (result, read.into_inner())
}

/// Both looks at the directory count: a user that is gone at the second one,
/// and a record that changed since the first.
#[test]
fn the_directory_is_looked_at_before_and_after() {
    let whole_ = whole();
    let (result, read) = export_and_meanwhile(&whole_.sealed, || {});
    result.expect("export");
    assert!(read);

    let whole_ = whole();
    let mut user = Some(std::fs::File::open(whole_.sealed.dir.join(LOG)).expect("open"));
    let (result, read) = export_and_meanwhile(&whole_.sealed, || drop(user.take()));
    assert!(matches!(result, Err(HandoverError::InUse { .. })) && !read, "{result:?}");

    let whole_ = whole();
    let marker = committed_head_marker::marker_path(&whole_.sealed.dir);
    let (result, read) = export_and_meanwhile(&whole_.sealed, || std::fs::write(&marker, b"x").expect("written"));
    assert!(read && result.is_err() && !whole_.sealed.out().exists(), "{result:?}");
    std::fs::remove_file(&marker).expect("removed");
    std::fs::remove_file(whole_.sealed.root.path().join("pipe.log")).expect("removed");
    // The export has the directory, and so this is no member's write.
    let append = |log: &Path| std::fs::OpenOptions::new().append(true).open(log).and_then(|mut log| std::io::Write::write_all(&mut log, b"x"));
    let (result, _) = export_and_meanwhile(&whole_.sealed, || append(&whole_.sealed.dir.join(LOG)).expect("written"));
    assert!(matches!(&result, Err(HandoverError::Changed(names)) if names == LOG), "{result:?}");
    assert!(!whole_.sealed.out().exists());
}

/// The tool names the directory in its own arguments: this test, run again with
/// the directory as an argument, looks at it.
#[test]
fn a_node_is_known_by_the_name_of_its_program() {
    use super::holders::is_node_program;
    for (line, name) in [
        (&b"/opt/n42-node\0--x\0"[..], Some("n42-node")),
        (b"h2_validator\0", Some("h2_validator")),
        (b"./n42\0node\0", Some("n42")),
        (b"/usr/bin/tail\0/opt/n42-node.log\0", None),
        (b"", None),
    ] {
        assert_eq!(is_node_program(line).as_deref(), name);
    }
}

#[test]
fn the_own_arguments_are_no_user() {
    const NAME: &str = "handover::tests::the_own_arguments_are_no_user";
    let last = PathBuf::from(std::env::args().next_back().expect("an argument"));
    if last.is_dir() {
        holders::check_unused(&last, None).expect("nobody uses it");
        return;
    }
    let sealed = Sealed::new();
    let status = std::process::Command::new(std::env::current_exe().expect("a path"))
        .args(["--exact", NAME])
        .arg(&sealed.dir)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .expect("runs");
    assert!(status.success());
}

#[test]
fn a_member_that_abstains_is_refused() {
    // Under a floor that the operator gave.
    let given = Sealed::new();
    given.store().vote_log().expect("log").record_given_floor(500).expect("given");
    given.vote(565, &qc(563, B256::repeat_byte(3), Domain::Prepare));
    assert!(matches!(given.refused(), HandoverError::NotWhole(why) if why.contains("the given vote floor 500")));

    // Without a floor, its Timeouts recorded.
    let sealed = Sealed::new();
    sealed.store().floor_start(None, ElHead::GENESIS).expect("abstains");
    sealed.timeout(30, &qc(20, B256::repeat_byte(3), Domain::Prepare));
    assert!(matches!(sealed.refused(), HandoverError::NotWhole(why) if why.contains("no vote floor")));

    // After a loss.
    let whole = whole();
    std::fs::remove_file(whole.sealed.dir.join(LOG)).expect("lost");
    whole.sealed.store().floor_start(None, ElHead::GENESIS).expect("abstains");
    whole.sealed.enter(600);
    whole.sealed.timeout(600, &whole.lock);
    assert!(matches!(whole.sealed.refused(), HandoverError::NotWhole(why) if why.contains("was lost")));
}

#[test]
fn a_floor_has_to_be_passed_by_the_lock() {
    for (floor, passed) in [(562, true), (563, false), (564, false)] {
        let sealed = Sealed::new();
        sealed.store().floor_start(Some(floor), ElHead::GENESIS).expect("a floor");
        sealed.vote(565, &qc(563, B256::repeat_byte(3), Domain::Prepare));
        if passed {
            assert_eq!(sealed.export().expect("export").file.signed_parts.floor, Some(floor));
        } else {
            assert!(matches!(sealed.refused(), HandoverError::FloorNotPassed { lock: 563, .. }), "{floor}");
        }
    }
    // Not by an entry certificate; by a commit it can.
    for (commit, passed) in [(false, false), (true, true)] {
        let sealed = Sealed::new();
        sealed.store().floor_start(Some(564), ElHead::GENESIS).expect("a floor");
        let lock = qc(563, B256::repeat_byte(3), Domain::Prepare);
        sealed.vote(566, &lock);
        let higher = qc(566, B256::repeat_byte(4), Domain::Commit);
        if commit {
            sealed.checkpoint(566, &lock, &higher);
        } else {
            sealed.enter_by(&higher);
        }
        if passed {
            assert_eq!(sealed.export().expect("export").file.lock.view, 566);
        } else {
            assert!(matches!(sealed.refused(), HandoverError::FloorNotPassed { floor: 564, lock: 563 }));
        }
    }
    // A floor that was asked for and not recorded yet.
    let whole = whole();
    whole.sealed.store().begin_vote_floor_request(Some(900)).expect("request");
    assert!(matches!(whole.sealed.refused(), HandoverError::NotWhole(why) if why.contains("900")));
}

/// A first commit that headers have not placed yet: the file is named among the
/// records, and as long as it is there nothing is written.
#[test]
fn a_member_whose_first_commit_is_still_compared_is_refused() {
    let whole = whole();
    let file = whole.sealed.dir.join("first-commit.bin");
    for bytes in [&b"N42FCM01"[..], b""] {
        std::fs::write(&file, bytes).expect("written");
        assert!(matches!(whole.sealed.refused(), HandoverError::NotWhole(why) if why.contains("first-commit.bin")));
    }
    std::fs::remove_file(&file).expect("decided");
    let exported = whole.sealed.export().expect("export");
    let named = exported.file.records.iter().find(|record| record.name == "first-commit.bin").expect("named");
    assert_eq!((named.len, named.sha256), (None, None));
    std::fs::write(&file, b"later").expect("written");
    let changed = second_look(&read(&exported), &whole.sealed.dir).expect_err("changed");
    assert!(matches!(changed, HandoverError::Changed(names) if names == "first-commit.bin"));
}

/// The records are the writer's own: a reader takes names it does not know, and
/// files that were not there.
#[test]
fn a_reader_takes_the_records_as_they_are() {
    let whole = whole();
    let exported = whole.sealed.export().expect("export");
    let handover = changed(&exported, |file| {
        file["records"] = json!([{ "name": "CURRENT", "len": null, "sha256": null }, { "name": "000123.log", "len": 7, "sha256": B256::ZERO }]);
    })
    .expect("a file of another writer");
    handover.verify(&member()).expect("verified");
}

/// What a safety halt or an execution halt can leave in a directory: either file
/// alone, both, and a begun write of either; each also cut and with a mode that
/// nobody may read.
fn halts() -> Vec<(Vec<&'static str>, &'static [u8], u32)> {
    let mut out = Vec::new();
    for files in [
        vec!["safety-halt.json"],
        vec!["fork-evidence.json"],
        vec!["safety-halt.json", "fork-evidence.json"],
        vec!["safety-halt.json.tmp"],
        vec!["fork-evidence.json.tmp"],
        vec!["execution-halt.json"],
        vec!["refused-commit.json"],
        vec!["refused-commit.json", "execution-halt.json"],
        vec!["execution-halt.json.tmp"],
        vec!["refused-commit.json.tmp"],
    ] {
        for (bytes, mode) in [(&b"{}"[..], 0o600), (b"", 0o600), (b"{ a", 0o600), (b"{}", 0o000)] {
            out.push((files.clone(), bytes, mode));
        }
    }
    out
}

fn leave_halt(dir: &Path, (files, bytes, mode): &(Vec<&'static str>, &'static [u8], u32)) {
    for file in files {
        std::fs::write(dir.join(file), bytes).expect("halt");
        std::fs::set_permissions(dir.join(file), std::fs::Permissions::from_mode(*mode)).expect("mode");
    }
}

#[test]
fn a_halted_member_is_refused() {
    let whole = whole();
    for halt in halts() {
        leave_halt(&whole.sealed.dir, &halt);
        let err = whole.sealed.refused();
        // Of one that nobody can read it is not said what it is; the begun write
        // of one is no record, and its name is enough.
        let not_read = halt.2 == 0 && !halt.0[0].ends_with(".tmp");
        let refused = match &err {
            HandoverError::Store(crate::StoreError::HaltNotRead { .. }) => not_read,
            HandoverError::Io { path, .. } => not_read && halt.0.iter().any(|file| path.ends_with(file)),
            HandoverError::NotWhole(why) => !not_read && why.contains("halted"),
            _ => false,
        };
        assert!(refused, "{halt:?}: {err}");
        for file in &halt.0 {
            std::fs::remove_file(whole.sealed.dir.join(file)).expect("removed");
        }
    }
    whole.sealed.export().expect("without them it is a whole record");
}

/// The halt that a member took over with its own handover file, whether it can be
/// read or not: no further file is made before it is over.
#[test]
fn a_member_whose_handed_halt_stands_is_refused() {
    let whole = whole();
    let halt = super::halt::TakenHalt { file: B256::repeat_byte(1), block: whole.commit.hash, height: 10, qc: None };
    halt.take(&whole.sealed.dir).expect("written");
    let named = |err: HandoverError| matches!(&err, HandoverError::NotWhole(why) if why.contains("that halt is not over"));
    assert!(named(whole.sealed.refused()));
    std::fs::write(whole.sealed.dir.join(super::halt::HALT_FILE), b"{").expect("written");
    assert!(named(whole.sealed.refused()));
    halt.take(&whole.sealed.dir).expect("written");
    super::halt::end(&whole.sealed.dir).expect("over");
    whole.sealed.export().expect("over, it is a whole record");
}

/// Leaves the halt on `block` in the sealed directory, as the running member does.
fn halted_on(dir: &Path, block: &Block, number: Option<u64>, holder: u64) -> crate::execution_halt::RefusedCommit {
    let refused = crate::execution_halt::RefusedCommit {
        holder: crate::safety_halt::Holder {
            chain_id: holder,
            genesis_hash: member().identity.genesis_hash,
            validator: alloy_primitives::hex::encode(member().public_key().expect("a key").to_bytes()),
        },
        block: block.hash,
        number,
        reason: "state root mismatch".to_owned(),
        own_block: false,
        commit_qc: None,
        halted_at_ms: 1,
        executed_at_ms: None,
    };
    crate::execution_halt::persist(dir, &refused).expect("written");
    refused
}

fn export_on(sealed: &Sealed, block: Option<B256>) -> Result<Exported, HandoverError> {
    super::export_halted(&sealed.dir, &sealed.out(), &member(), &sealed.logs(), 1_766_500_000, block, |_| ())
}

/// A member that has halted on a refused commit is exported only with that very
/// block given, and the file names it with its height.
#[test]
fn a_member_halted_on_a_refused_commit_is_exported_with_its_block_named() {
    let chain = member().identity.chain_id;
    let whole = whole();
    let (sealed, commit) = (&whole.sealed, &whole.commit);
    for (number, holder, given, says) in [
        (Some(10), chain, None, "written word"),
        (Some(10), chain, Some(whole.top.hash), "not on"),
        (None, chain, Some(commit.hash), "whose height is not on record"),
        (Some(10), chain + 1, Some(commit.hash), "does not name it"),
        (Some(9), chain, Some(commit.hash), "does not fit the commit"),
    ] {
        halted_on(&sealed.dir, commit, number, holder);
        let err = export_on(sealed, given).expect_err("refused").to_string();
        assert!(err.contains(says), "{says:?} is not in {err:?}");
        assert!(!sealed.out().exists() && !sealed.dir.join(MARK).exists());
    }
    halted_on(&sealed.dir, commit, Some(10), chain);
    // The other halts refuse it as before.
    std::fs::write(sealed.dir.join("own-key-halt.json"), b"{}").expect("a halt");
    export_on(sealed, Some(commit.hash)).expect_err("halted on its own key, too");
    std::fs::remove_file(sealed.dir.join("own-key-halt.json")).expect("removed");

    let exported = export_on(sealed, Some(commit.hash)).expect("export");
    let handover = read(&exported);
    // The committed head is that block, so its certificate is there too.
    let own = qc(547, commit.hash, Domain::Commit);
    let halt = format::HaltedOn { block: commit.hash, height: 10, qc: Some(encode_qc(&own).expect("encode")) };
    assert_eq!(handover.file.halted_execution, Some(halt));
    let halted = handover.verify(&member()).expect("verified").halted_execution.expect("a halt");
    assert_eq!((halted.block, halted.height, halted.qc), (commit.hash, 10, Some(own)));
    // What stands in the way of the halt's end belongs to the records.
    std::fs::write(sealed.dir.join("refused-commit.json"), b"{}").expect("changed");
    assert!(matches!(second_look(&handover, &sealed.dir), Err(HandoverError::Changed(what)) if what.contains("refused-commit.json")));
}

/// The certificate on record goes into the file where it is a commit certificate of
/// the block itself, and the reader takes no other. Without one the file says so.
#[test]
fn the_certificate_of_the_halted_block_is_verified_at_both_ends() {
    let whole = whole();
    let below = block(8, B256::repeat_byte(7), 540, 0);
    let mut refused = halted_on(&whole.sealed.dir, &below, Some(8), member().identity.chain_id);
    let forged = QuorumCertificate { view: 541, ..qc(540, below.hash, Domain::Commit) };
    for wrong in [qc(540, below.hash, Domain::Prepare), qc(540, whole.middle.hash, Domain::Commit), forged] {
        refused.commit_qc = Some(wrong);
        crate::execution_halt::persist(&whole.sealed.dir, &refused).expect("written");
        export_on(&whole.sealed, Some(below.hash)).expect_err("not a commit of the block");
        assert!(!whole.sealed.dir.join(MARK).exists());
    }
    let own = qc(540, below.hash, Domain::Commit);
    refused.commit_qc = Some(own.clone());
    crate::execution_halt::persist(&whole.sealed.dir, &refused).expect("written");
    let exported = export_on(&whole.sealed, Some(below.hash)).expect("export");
    assert_eq!(read(&exported).verify(&member()).expect("verified").halted_execution.expect("a halt").qc, Some(own));
    assert!(!exported.notes.iter().any(|note| note.contains("no commit certificate")));
    let hex = |qc: &QuorumCertificate| json!(encode_qc(qc).expect("encode").to_string());
    for wrong in [hex(&qc(540, below.hash, Domain::Prepare)), hex(&qc(540, whole.middle.hash, Domain::Commit)), hex(&qc(547, below.hash, Domain::Commit))] {
        let file = changed(&exported, |file| file["halted_execution"]["qc"] = wrong).expect("read");
        file.verify(&member()).expect_err("not a commit of the block that fits");
    }
    changed(&exported, |file| drop(file["halted_execution"].as_object_mut().expect("an object").remove("qc"))).expect_err("a member is missing");
    let whole_file = std::fs::read(&exported.path).expect("read");
    changed(&exported, |file| file["halted_execution"]["other"] = json!(1)).expect_err("an unknown member");
    std::fs::write(&exported.path, whole_file).expect("as it was");
    let without = changed(&exported, |file| file["halted_execution"]["qc"] = Value::Null).expect("read");
    assert_eq!(without.verify(&member()).expect("verified").halted_execution.expect("a halt").qc, None);
}

/// A block that no certificate names itself is exported without one, with a note.
#[test]
fn a_halt_without_a_certificate_is_exported_with_a_note() {
    let whole = whole();
    let below = block(8, B256::repeat_byte(7), 540, 0);
    halted_on(&whole.sealed.dir, &below, Some(8), member().identity.chain_id);
    let exported = export_on(&whole.sealed, Some(below.hash)).expect("export");
    assert_eq!(exported.file.halted_execution, Some(format::HaltedOn { block: below.hash, height: 8, qc: None }));
    assert!(exported.notes.iter().any(|note| note.contains("no commit certificate")), "{:?}", exported.notes);
}

/// Without a halt the block is not given, and the file has no such member; a
/// `null` in its place is another spelling.
#[test]
fn a_file_without_a_halt_does_not_name_one() {
    let whole = whole();
    let err = export_on(&whole.sealed, Some(whole.commit.hash)).expect_err("no halt").to_string();
    assert!(err.contains("holds no such halt"), "{err}");
    let exported = whole.sealed.export().expect("export");
    assert!(!std::fs::read_to_string(&exported.path).expect("json").contains("halted_execution"));
    changed(&exported, |file| file["halted_execution"] = Value::Null).expect_err("another spelling");
}

/// A member whose key was heard elsewhere stays where that is on record, while
/// it waits, once it has come back, and halted.
#[test]
fn a_member_whose_key_was_heard_elsewhere_is_refused() {
    use n42_h2_consensus::{OwnKeyRecord, OwnKeyState};
    let whole = whole();
    let write = |file: &str, record: &OwnKeyRecord| {
        std::fs::write(whole.sealed.dir.join(file), serde_json::to_vec(record).expect("json")).expect("write");
    };
    for (state, counted, says) in [
        (OwnKeyState::CameBack, true, "would not know of it"),
        (OwnKeyState::Waits, false, "this record does not hold it"),
        (OwnKeyState::Waits, true, "this record does not hold it"),
        (OwnKeyState::DoubleSigned, true, "halted on messages of its own key"),
    ] {
        write("own-key.json", &OwnKeyRecord { state, view: 3, counted, messages: Vec::new(), floor_lost: false });
        let err = whole.sealed.refused();
        assert!(matches!(&err, HandoverError::NotWhole(why) if why.contains(says)), "{state:?}, {counted}: {err}");
    }
    std::fs::remove_file(whole.sealed.dir.join("own-key.json")).expect("removed");
    write("own-key-halt.json", &OwnKeyRecord { state: OwnKeyState::SecondSigner, view: 3, counted: true, messages: Vec::new(), floor_lost: false });
    let err = whole.sealed.refused();
    assert!(matches!(&err, HandoverError::NotWhole(why) if why.contains("halted on messages of its own key")), "{err}");
    std::fs::remove_file(whole.sealed.dir.join("own-key-halt.json")).expect("removed");
    // Heard under a collected floor alone: nothing was counted.
    write("own-key.json", &OwnKeyRecord { state: OwnKeyState::CameBack, view: 3, counted: false, messages: Vec::new(), floor_lost: false });
    whole.sealed.export().expect("the floor since covers it");
}

/// The export and the second look hold the sealed directory as a member does:
/// refused while another process has it, and it has the directory for as long as
/// they run. Neither makes a lock file.
#[test]
fn an_export_and_a_second_look_take_the_directorys_locks() {
    use n42_h2_consensus::dir_lock::{DirLock, LOCK_FILE};
    let whole = whole();
    let dir = &whole.sealed.dir;
    let _ = std::fs::remove_file(dir.join(LOCK_FILE));
    let taken = std::sync::Mutex::new(None);
    let (result, looked) = export_and_meanwhile(&whole.sealed, || {
        *taken.lock().expect("held by nobody") = Some(DirLock::take(dir).map(drop).map_err(|err| err.kind()));
    });
    let exported = result.expect("export");
    assert!(looked);
    assert_eq!(taken.into_inner().expect("a look"), Some(Err(std::io::ErrorKind::WouldBlock)));
    second_look(&read(&exported), dir).expect("unchanged");
    assert!(!dir.join(LOCK_FILE).exists(), "neither made one");

    let held = DirLock::take(dir).expect("free again");
    second_look(&read(&exported), dir).expect_err("taken");
    drop(held);
    second_look(&read(&exported), dir).expect("free again");
}

#[test]
fn the_logs_are_a_condition() {
    let whole = whole();
    let log = whole.sealed.root.path().join("node.log");
    let fresh = format!("validator    : index {ME} of 4 (f = 1)\nstate        : /x, fresh\n");
    for halt in crate::safety_halt::HALT_LINES {
        std::fs::write(&log, format!("{fresh}2026-12-22T18:00:00Z ERROR n42.h2.node: {halt} ...\n")).expect("log");
        assert!(matches!(whole.sealed.refused(), HandoverError::Logs(why) if why.contains("halted")), "{halt}");
    }
    let halt = n42_h2_consensus::LINE_OWN_KEY_HALT;
    std::fs::write(&log, format!("{fresh}2026-12-22T18:00:00Z ERROR n42::cl::own_key: {halt}: this key has ...\n")).expect("log");
    assert!(matches!(whole.sealed.refused(), HandoverError::Logs(why) if why.contains("messages of its own key")));
    let line = "2026 INFO n42.h2.node: journal missing, vote floor 88 (W0 63, N0 64 from 3 members) w0=63\n";
    for (what, text) in [
        ("ended by reports", format!("{fresh}{line}").into_bytes()),
        ("the first start is missing", format!("validator    : index {ME} of 4\nstate        : resuming at view 7 (last voted 6)\n").into_bytes()),
        ("nothing names the member", b"state        : /x, fresh\n".to_vec()),
        ("another member's", format!("{fresh}validator    : index {} of 4 (f = 1)\n", ME + 1).into_bytes()),
        ("a longer number", format!("{fresh}validator    : index {ME}0 of 40 (f = 13)\n").into_bytes()),
        ("compressed", b"\x1f\x8b\x08state        : /x, fresh\n".to_vec()),
    ] {
        std::fs::write(&log, text).expect("log");
        assert!(matches!(whole.sealed.refused(), HandoverError::Logs(_)), "{what}");
    }
    // Beside one that has all that is asked for.
    std::fs::write(&log, &fresh).expect("log");
    let packed = whole.sealed.root.path().join("node.log.1.zst");
    for magic in [&b"\x1f\x8b"[..], b"\x28\xb5\x2f\xfd", b"\xfd7zXZ", b"BZh"] {
        std::fs::write(&packed, [magic, b"..."].concat()).expect("log");
        let both = export(&whole.sealed.dir, &whole.sealed.out(), &member(), &[log.clone(), packed.clone()], 0);
        assert!(matches!(both, Err(HandoverError::Logs(why)) if why.contains("compressed")));
    }
    // Where the reports alone end nothing the line says so.
    let line = "INFO journal missing, vote floor 88 (W0 63, N0 64 from 3 members); nothing is signed until a commit above it is durable w0=63\n";
    std::fs::write(&log, format!("{fresh}{line}")).expect("log");
    whole.sealed.export().expect("a member that came back by a commit above the floor");
    let none = export(&whole.sealed.dir, &whole.sealed.out(), &member(), &[], 0);
    assert!(matches!(none, Err(HandoverError::Logs(why)) if why.contains("no logs were given")));
}

#[test]
fn a_file_for_another_member_or_chain_is_refused() {
    let whole = whole();
    let handover = read(&whole.sealed.export().expect("export"));
    let foreign = |change: fn(&mut Member)| {
        let mut other = member();
        change(&mut other);
        match handover.verify(&other) {
            Err(HandoverError::Foreign { field, .. }) => field,
            other => panic!("not refused as foreign: {other:?}"),
        }
    };
    assert_eq!(foreign(|member| member.identity.chain_id = 94), "the chain id");
    assert_eq!(foreign(|member| member.identity.genesis_hash = B256::repeat_byte(1)), "the genesis hash");
    assert_eq!(foreign(|member| member.index = 1), "the member index");
    assert_eq!(
        foreign(|member| {
            let mut infos = member.validators.validator_infos();
            infos.swap(0, 1);
            member.validators = ValidatorSet::new(&infos, 1);
        }),
        "the validator set"
    );
    // The index is right and the key is another's.
    let whole = self::whole();
    let exported = whole.sealed.export().expect("export");
    let other = Bytes::from(keys()[0].public_key().to_bytes().to_vec());
    let handover = changed(&exported, |value| value["public_key"] = json!(other.to_string())).expect("the form is right");
    assert!(matches!(handover.verify(&member()), Err(HandoverError::Foreign { field: "the public key", .. })));

    let mut outside = member();
    outside.index = 4;
    assert!(matches!(
        export(&whole.sealed.dir, &whole.sealed.root.path().join("x"), &outside, &whole.sealed.logs(), 0),
        Err(HandoverError::NoSuchMember { index: 4, members: 4 })
    ));
}

#[test]
fn the_lock_verifies_in_the_domain_it_names_and_no_other() {
    let whole = whole();
    let exported = whole.sealed.export().expect("export");
    let refused = |change: &dyn Fn(&mut Value)| {
        let original = std::fs::read(&exported.path).expect("json");
        let err = changed(&exported, change).expect("the form is right").verify(&member()).expect_err("refused");
        std::fs::write(&exported.path, original).expect("restore");
        err
    };
    assert!(matches!(refused(&|value| value["lock"]["domain"] = json!("commit")), HandoverError::Lock(_)));
    assert!(matches!(refused(&|value| value["lock"]["view"] = json!(562)), HandoverError::Lock(_)));
    let mut forged = whole.lock;
    forged.view = 564;
    let forged = encode_qc(&forged).expect("encode").to_string();
    assert!(matches!(
        refused(&|value| {
            value["lock"]["qc"] = json!(forged);
            value["lock"]["view"] = json!(564);
        }),
        HandoverError::QcDoesNotVerify { view: 564, .. }
    ));
    let long = format!("{}00", exported.file.lock.qc);
    assert!(matches!(refused(&|value| value["lock"]["qc"] = json!(long)), HandoverError::Lock(_)));
}

#[test]
fn the_form_is_strict() {
    let whole = whole();
    let exported = whole.sealed.export().expect("export");
    let text = std::fs::read_to_string(&exported.path).expect("json");
    let refused = |text: &str| {
        std::fs::write(&exported.path, text).expect("write");
        match Handover::read(&exported.path) {
            Err(HandoverError::Format(why)) => why,
            other => panic!("not refused: {other:?}"),
        }
    };
    let refused_value = |change: &dyn Fn(&mut Value)| {
        std::fs::write(&exported.path, &text).expect("write");
        match changed(&exported, change) {
            Err(HandoverError::Format(why)) => why,
            other => panic!("not refused: {other:?}"),
        }
    };
    let gone = |value: &mut Value, name: &str| drop(value.as_object_mut().expect("an object").remove(name));

    assert!(refused_value(&|value| value["version"] = json!(2)).contains("version"));
    assert!(refused_value(&|value| value["format"] = json!("other")).contains("format"));
    assert!(refused_value(&|value| gone(value, "signed_up_to")).contains("missing field"));
    assert!(refused_value(&|value| gone(&mut value["signed_parts"], "timeout")).contains("missing field"));
    assert!(refused_value(&|value| value["more"] = json!(1)).contains("unknown field"));
    assert!(refused_value(&|value| gone(value, "commit")).contains("missing field"));
    assert!(refused_value(&|value| value["lock_block"] = json!("committed")).contains("do not fit"));
    assert!(refused_value(&|value| value["lock_block"] = json!("missing")).contains("do not fit"));
    assert!(refused_value(&|value| value["blocks"] = json!([])).contains("do not fit"));
    assert!(refused_value(&|value| value["records"][0]["len"] = Value::Null).contains("half named"));
    assert!(refused_value(&|value| value["records"] = json!([])).contains("records"));
    assert!(refused_value(&|value| value["client"] = json!("a/b")).contains("characters"));
    let upper = format!("0x{}", "48".repeat(32)).replacen("48", "4A", 1);
    assert!(refused_value(&|value| value["genesis_hash"] = json!(upper)).contains("spelling"));

    assert!(refused(&text.replacen("\"chain_id\"", "\"chain_id\": 1143, \"chain_id\"", 1)).contains("duplicate"));
    assert!(refused(&text.replacen("\"view\": 563", "\"view\": 563, \"view\": 563", 1)).contains("duplicate"));
    assert!(refused(&text.replacen("\"created_at\": 1766500000", "\"created_at\": 1766500001", 1)).contains("checksum"));
    assert!(refused(&format!("{text}{{}}")).contains("trailing"));
    assert!(refused(&text[..text.len() / 2]).contains("EOF"));
    // By its size, before it is read.
    let size = MAX_JSON_BYTES as usize + 1;
    assert!(refused(&" ".repeat(size)).contains(&format!("{size} bytes, over the limit")));
}

/// Number and size are refused by the JSON alone: no block file is opened.
#[test]
fn the_limits_are_checked_before_a_block_is_read() {
    let whole = whole();
    let exported = whole.sealed.export().expect("export");
    for entry in &exported.file.blocks {
        std::fs::remove_file(whole.sealed.out().join(entry.file_name())).expect("remove");
    }
    let text = std::fs::read(&exported.path).expect("json");
    let refused = |change: &dyn Fn(&mut Value)| {
        std::fs::write(&exported.path, &text).expect("write");
        match changed(&exported, change) {
            Err(HandoverError::Format(why)) => why,
            other => panic!("not refused: {other:?}"),
        }
    };
    let many = |value: &mut Value, count: usize, len: u64| {
        let mut entry = value["blocks"][0].clone();
        entry["len"] = json!(len);
        value["blocks"] = json!(vec![entry; count]);
    };
    let limit = super::format::max_block_file_bytes();
    assert!(refused(&|value| many(value, MAX_BLOCKS + 1, 10)).contains("blocks"));
    assert!(refused(&|value| many(value, 1, limit + 1)).contains("at most"));
    assert!(refused(&|value| many(value, 1, 0)).contains("at most"));
    assert!(refused(&|value| many(value, MAX_BLOCKS, limit)).contains("of blocks"));
}

/// A block file is a regular file in the file's own directory, of the length
/// and the bytes named.
#[test]
fn a_block_file_that_is_not_the_one_named_is_refused() {
    let whole = whole();
    let exported = whole.sealed.export().expect("export");
    let handover = read(&exported);
    let last = exported.file.blocks.last().expect("a block");
    let path = whole.sealed.out().join(last.file_name());
    let good = std::fs::read(&path).expect("bytes");
    let refused = || handover.verify(&member()).expect_err("refused");

    let mut bad = good.clone();
    *bad.last_mut().expect("a byte") ^= 1;
    std::fs::write(&path, &bad).expect("write");
    assert!(matches!(refused(), HandoverError::Block { .. }));
    std::fs::write(&path, [&good[..], b"x"].concat()).expect("write");
    assert!(matches!(refused(), HandoverError::Format(_)), "longer than named");
    std::fs::write(&path, &good[..good.len() - 1]).expect("write");
    assert!(matches!(refused(), HandoverError::Block { .. }), "shorter than named");

    // The bytes are a good answer for that block, and not those of the file.
    std::fs::write(&path, &good).expect("write");
    let mut other = handover.clone();
    other.file.blocks.last_mut().expect("a block").sha256 = B256::ZERO;
    let err = other.verify(&member()).expect_err("refused");
    assert!(matches!(&err, HandoverError::Block { reason, .. } if reason.contains("checksum")), "{err}");

    std::fs::remove_file(&path).expect("remove");
    let outside = whole.sealed.root.path().join("elsewhere");
    std::fs::write(&outside, &good).expect("write");
    std::os::unix::fs::symlink(&outside, &path).expect("link");
    assert!(matches!(refused(), HandoverError::Io { .. }), "a link leads out of the directory");
    std::fs::remove_file(&path).expect("remove");
    assert!(matches!(refused(), HandoverError::Io { .. }), "missing");
    std::fs::write(&path, &good).expect("write");
    handover.verify(&member()).expect("whole again");
}

/// Blocks whose files match the JSON, and are not the chain up to the lock.
#[test]
fn the_blocks_are_one_chain_that_ends_in_the_lock() {
    let whole = whole();
    let exported = whole.sealed.export().expect("export");
    let text = std::fs::read(&exported.path).expect("json");
    let verdict = |blocks: &[(B256, u64, Vec<u8>)]| {
        std::fs::write(&exported.path, &text).expect("write");
        let entries: Vec<Value> = blocks
            .iter()
            .map(|(hash, number, raw)| {
                let entry = format::BlockEntry { number: *number, hash: *hash, len: raw.len() as u64, sha256: sha256(raw) };
                std::fs::write(whole.sealed.out().join(entry.file_name()), raw).expect("block");
                serde_json::to_value(entry).expect("json")
            })
            .collect();
        let place = match blocks.len() {
            0 => ("missing", "part"),
            1 => ("in_file", "part"),
            _ => ("in_file", "whole"),
        };
        let file = changed(&exported, |value| {
            value["blocks"] = json!(entries);
            (value["lock_block"], value["chain"]) = (json!(place.0), json!(place.1));
        });
        file.expect("the form is right").verify(&member())
    };
    let framed = |digest: &[u8], body: &Bytes| {
        let mut fork_digest = [0u8; 4];
        fork_digest.copy_from_slice(&digest[..4]);
        n42_h2_net::rpc::encode_block_reply(&Ok(n42_h2_net::BlockChunk { fork_digest, rlp: body.clone() })).expect("frame")
    };
    let file = |block: &Block| (block.hash, block.number, framed(GENESIS.as_slice(), &block.body));
    let why = |blocks: &[(B256, u64, Vec<u8>)]| match verdict(blocks) {
        Err(HandoverError::Block { reason, .. }) => reason,
        other => panic!("not refused: {other:?}"),
    };
    let (commit, middle, top) = (&whole.commit, &whole.middle, &whole.top);
    verdict(&[file(middle), file(top)]).expect("as written");
    verdict(&[file(top)]).expect("a shorter chain");
    verdict(&[]).expect("no blocks: the others have to give them");

    assert!(why(&[file(middle)]).contains("not the lock's"));
    let beside = block(12, B256::repeat_byte(6), 562, 1);
    assert!(why(&[file(middle), file(&beside)]).contains("not a child"));
    assert!(why(&[file(middle), file(middle)]).contains("not a child"));
    assert!(why(&[file(commit), file(top)]).contains("not above the commit's"));
    assert!(why(&[file(top), file(middle)]).contains("does not begin above"));
    assert!(why(&[(middle.hash, 11, file(top).2)]).contains("the body is of block"));
    assert!(why(&[(top.hash, 13, file(top).2)]).contains("number"));
    assert!(why(&[(top.hash, 12, framed(&[1, 2, 3, 4], &top.body))]).contains("fork digest"));
    assert!(why(&[(top.hash, 12, [&file(top).2[..], b"x"].concat())]).contains("after the block"));

    // A transaction the header does not know.
    let mut body = &top.body[..];
    alloy_rlp::Header::decode(&mut body).expect("a list");
    let header = <N42Header as alloy_rlp::Decodable>::decode(&mut body).expect("the header");
    // (The header's gas limit bounds the number of transactions.)
    let mut roomy = header;
    roomy.gas_limit = 30_000_000;
    let tx = [Bytes::from_static(&[0x02, 0xc0])];
    let with_tx = Bytes::from(n42_h2_net::encode_block_rlp_raw(&roomy, &tx, &[], None));
    assert!(why(&[(roomy.hash_slow(), 12, framed(GENESIS.as_slice(), &with_tx))]).contains("transactions"));
}

/// A header whose view is above the certificate that names it.
#[test]
fn a_block_of_a_later_view_than_the_lock_is_refused() {
    let whole = whole();
    let late = block(12, whole.middle.hash, 566, 1);
    let sealed = &whole.sealed;
    sealed.enter(570);
    sealed.vote(570, &qc(565, late.hash, Domain::Prepare));
    sealed.journal(&late);
    let err = sealed.refused();
    assert!(err.to_string().contains("above the lock's"), "{err}");
}

#[test]
fn a_start_after_the_export_shows_at_the_second_look() {
    let whole = whole();
    let sealed = &whole.sealed;
    let handover = read(&sealed.export().expect("export"));
    second_look(&handover, &sealed.dir).expect("sealed");
    sealed.timeout(566, &whole.lock);
    match second_look(&handover, &sealed.dir) {
        Err(HandoverError::Changed(names)) => assert_eq!(names, LOG),
        other => panic!("not seen: {other:?}"),
    }

    let whole = self::whole();
    let sealed = &whole.sealed;
    let handover = read(&sealed.export().expect("export"));
    // Someone takes the mark away for a start and puts it back.
    let mark = std::fs::read(sealed.dir.join(MARK)).expect("the mark");
    std::fs::remove_file(sealed.dir.join(MARK)).expect("the mark");
    assert!(matches!(second_look(&handover, &sealed.dir), Err(HandoverError::Changed(names)) if names == MARK));
    sealed.store().floor_start(Some(700), ElHead::GENESIS).expect("a start with a floor");
    std::fs::write(sealed.dir.join(MARK), mark).expect("the mark");
    assert!(matches!(second_look(&handover, &sealed.dir), Err(HandoverError::Changed(names)) if names.contains("vote-floor.bin")));
}

/// No start takes a directory that a file was written from.
#[test]
fn a_directory_handed_over_is_never_started_again() {
    let whole = whole();
    let sealed = &whole.sealed;
    let first = sealed.export().expect("export");
    let member = Member { profile1: true, ..member() };
    let store = sealed.store().for_member(member.store_member().expect("member"));
    let before = tree(&sealed.dir);
    let el = ElHead::GENESIS;
    let head = crate::first_start::FirstStartHead { number: 10, hash: whole.commit.hash };
    let start = crate::first_start::FirstStart { head, floor: Some(600), el_head: (9, B256::ZERO), el, set: &member.validators, profile: member.signing };
    for (what, refused) in [
        ("plain", store.check_start_rules(None, el).expect_err("refused").to_string()),
        ("a floor", store.check_start_rules(Some(600), el).expect_err("refused").to_string()),
        ("an observer", store.observer_start().expect_err("refused").to_string()),
        ("a first start", store.check_first_start(&start).expect_err("refused").to_string()),
        ("a handover", store.check_handover_start(&member, &first.path, &sealed.dir, 600, None, el).expect_err("refused").to_string()),
    ] {
        assert!(refused.contains("a handover file was written from this directory"), "{what}: {refused}");
    }
    assert_eq!(tree(&sealed.dir), before, "nothing was written");
}

/// An export made again gives the first file byte for byte, whatever the clock
/// says, or none: a directory that has changed since gives no second one.
#[test]
fn an_export_made_again_gives_the_same_file() {
    let whole = whole();
    let sealed = &whole.sealed;
    let first = sealed.export().expect("export");
    let bytes = |exported: &Exported| {
        let dir = exported.path.parent().expect("dir").to_owned();
        let names = std::fs::read_dir(&dir).expect("read").map(|entry| entry.expect("entry").file_name());
        names.map(|name| (name.clone(), std::fs::read(dir.join(name)).expect("bytes"))).collect::<BTreeMap<_, _>>()
    };
    let into = |name: &str| export(&sealed.dir, &sealed.root.path().join(name), &member(), &sealed.logs(), 1_766_599_999);
    let before = tree(&sealed.dir);
    let again = into("again").expect("again");
    assert_eq!(bytes(&again), bytes(&first), "the file and its blocks");
    assert_eq!(tree(&sealed.dir), before, "the first mark stays");
    second_look(&read(&again), &sealed.dir).expect("the same file");

    // Everything a file is made from may be whole and yet not the same.
    sealed.timeout(570, &whole.lock);
    let given = read(&first).sha256;
    let err = into("later").expect_err("refused");
    assert!(matches!(err, HandoverError::OtherFile { given: named } if named == given), "{err}");
    assert!(!sealed.root.path().join("later").exists());

    // A mark that does not hold its file gives nothing.
    let mark = std::fs::read(sealed.dir.join(MARK)).expect("read");
    std::fs::write(sealed.dir.join(MARK), &mark[..mark.len() - 1]).expect("cut");
    into("cut").expect_err("refused");
    second_look(&read(&first), &sealed.dir).expect_err("refused");
}

/// A stop after the mark leaves no file, and the export is made again.
#[test]
fn a_stop_between_the_mark_and_the_file_is_made_good() {
    use crate::persistence::write_cut;
    let whole = whole();
    let sealed = &whole.sealed;
    let out = sealed.out();
    write_cut::then(move || std::fs::remove_file(out.join("handover.json.part")).expect("the file under its first name"));
    sealed.export().expect_err("stopped");
    assert!(!sealed.out().exists());
    let marked = tree(&sealed.dir);
    assert!(marked.contains_key(&sealed.dir.join(MARK)));
    let exported = sealed.export().expect("again");
    assert_eq!(tree(&sealed.dir), marked);
    second_look(&read(&exported), &sealed.dir).expect("the file the mark names");
}

/// What is written into the directory right after the mark is seen before the
/// file gets its name.
#[test]
fn a_record_that_moves_after_the_mark_gives_no_file() {
    use crate::persistence::write_cut;
    let whole = whole();
    let log = whole.sealed.dir.join(LOG);
    write_cut::then(move || {
        let mut raw = std::fs::read(&log).expect("read");
        raw.push(0);
        std::fs::write(&log, raw).expect("moved");
    });
    let err = whole.sealed.export().expect_err("refused");
    assert!(matches!(&err, HandoverError::Changed(names) if names == LOG), "{err}");
    assert!(!whole.sealed.out().exists());
}

/// The directory of [`whole`] with the vote-floor file each kind of start has left
/// there, and the state and floor the export leaves.
const FLOOR_FILES: [(&str, Option<(u8, u64)>, u8, u64); 4] = [
    ("none, as an earlier build leaves it", None, 9, 0),
    ("a floor of an earlier build", Some((1, 500)), 8, 500),
    ("a record without a floor", Some((9, 0)), 9, 0),
    ("a floor with its lock", Some((8, 500)), 8, 500),
];

fn with_floor_file(before: Option<(u8, u64)>) -> Whole {
    let whole = whole();
    if let Some((state, floor)) = before {
        for file in [FLOOR, "vote-abstain.bin"].iter().take(if floor > 0 { 2 } else { 1 }) {
            crate::persistence::write_floor_state(&whole.sealed.dir.join(file), state, floor).expect("written");
        }
    }
    whole
}

/// The state and the floor in the vote-floor file.
fn floor_file(dir: &Path) -> Option<(u8, u64)> {
    let raw = std::fs::read(dir.join(FLOOR)).ok()?;
    Some((raw[8], u64::from_le_bytes(raw[9..17].try_into().expect("8 bytes"))))
}

/// After an export no earlier build takes the directory, whatever its vote-floor
/// file was, and the vote log is as it was. The second look finds what the file
/// names, and an export made again gives the same bytes and writes nothing.
#[test]
fn an_export_keeps_earlier_builds_out() {
    for (what, before, state, floor) in FLOOR_FILES {
        let whole = with_floor_file(before);
        let sealed = &whole.sealed;
        let log = std::fs::read(sealed.dir.join(LOG)).expect("read");
        let evidence = sealed.store().start_evidence().expect("evidence");
        let exported = sealed.export().unwrap_or_else(|err| panic!("{what}: {err}"));
        assert_eq!(floor_file(&sealed.dir), Some((state, floor)), "{what}");
        assert!(crate::persistence::an_earlier_build_refuses(&sealed.dir), "{what}");
        assert_eq!(std::fs::read(sealed.dir.join(LOG)).expect("read"), log, "{what}");
        let after = sealed.store().start_evidence().expect("evidence");
        assert_eq!((after.floor, after.signed, after.lock), (evidence.floor, evidence.signed, evidence.lock), "{what}");
        second_look(&read(&exported), &sealed.dir).unwrap_or_else(|err| panic!("{what}: {err}"));

        let (there, bytes) = (tree(&sealed.dir), std::fs::read(&exported.path).expect("read"));
        std::fs::remove_dir_all(sealed.out()).expect("lost");
        let told = std::cell::Cell::new(0);
        let again = super::export_halted(&sealed.dir, &sealed.out(), &member(), &sealed.logs(), 1_766_599_999, None, |_| told.set(told.get() + 1));
        assert_eq!(std::fs::read(again.expect("again").path).expect("read"), bytes, "{what}");
        assert_eq!((tree(&sealed.dir), told.get()), (there, 0), "{what}: nothing is written");
    }
}

/// Cut off at each write into the directory: before the first one nothing has
/// changed, and from it on no earlier build takes the directory. There is no file
/// before both marks stand, and the same export goes on from each place.
#[test]
fn an_export_that_is_cut_off_leaves_no_way_back_to_an_earlier_build() {
    use crate::persistence::{an_earlier_build_refuses, write_cut};
    for (what, before, state, floor) in FLOOR_FILES {
        for writes in 0.. {
            let whole = with_floor_file(before);
            let sealed = &whole.sealed;
            let refused_before = an_earlier_build_refuses(&sealed.dir);
            write_cut::after(Some(writes));
            let done = sealed.export();
            write_cut::after(None);
            if done.is_ok() {
                assert_eq!(writes, if refused_before { 1 } else { 2 }, "{what}: one write for each mark");
                break;
            }
            assert!(!sealed.out().exists(), "{what}: cut after {writes}");
            assert!(!sealed.dir.join(MARK).exists(), "{what}: cut after {writes}, the last mark is the one that retires it");
            assert_eq!(an_earlier_build_refuses(&sealed.dir), refused_before || writes > 0, "{what}: cut after {writes}");
            let exported = sealed.export().unwrap_or_else(|err| panic!("{what}: cut after {writes}: {err}"));
            assert_eq!(floor_file(&sealed.dir), Some((state, floor)), "{what}: cut after {writes}");
            second_look(&read(&exported), &sealed.dir).unwrap_or_else(|err| panic!("{what}: cut after {writes}: {err}"));
        }
    }
}

/// The warning comes once every refusal is behind and before the first write.
#[test]
fn an_export_says_that_there_is_no_way_back_before_it_writes() {
    let whole = whole();
    let sealed = &whole.sealed;
    let before = tree(&sealed.dir);
    let told = std::cell::RefCell::new(Vec::new());
    let export = |logs: &[PathBuf]| {
        super::export_halted(&sealed.dir, &sealed.out(), &member(), logs, 1, None, |line| {
            assert_eq!(tree(&sealed.dir), before, "nothing is written yet");
            assert!(sealed.out().join("handover.json.part").exists(), "the file is whole and checked");
            told.borrow_mut().push(line.to_owned());
        })
    };
    export(&[]).expect_err("no logs");
    assert!(told.borrow().is_empty(), "a refusal says nothing of it");
    export(&sealed.logs()).expect("export");
    assert_eq!(*told.borrow(), [export::NO_WAY_BACK]);
}

/// The vote-floor file is a record as before: one that changes after the export is
/// seen, and the export made again does not mend it.
#[test]
fn a_floor_file_that_is_changed_after_the_export_is_seen() {
    let whole = whole();
    let sealed = &whole.sealed;
    let exported = read(&sealed.export().expect("export"));
    std::fs::remove_file(sealed.dir.join(FLOOR)).expect("gone");
    assert!(matches!(second_look(&exported, &sealed.dir), Err(HandoverError::Changed(names)) if names == FLOOR));
    std::fs::remove_dir_all(sealed.out()).expect("lost");
    assert!(matches!(sealed.export(), Err(HandoverError::OtherFile { .. })));
    assert!(!sealed.dir.join(FLOOR).exists());
}

/// The marks are durable before the file is there: without them nothing is given out.
#[test]
fn no_file_is_given_out_without_the_mark() {
    use crate::persistence::write_cut;
    let whole = whole();
    let sealed = &whole.sealed;
    write_cut::after(Some(0));
    let err = sealed.refused();
    write_cut::after(None);
    assert!(matches!(&err, HandoverError::Store(crate::persistence::StoreError::Io { path, .. }) if path.ends_with(FLOOR)), "{err:?}");
    write_cut::after(Some(1));
    let err = sealed.export().expect_err("no second mark");
    write_cut::after(None);
    assert!(matches!(&err, HandoverError::Store(crate::persistence::StoreError::Io { path, .. }) if path.ends_with(MARK)), "{err:?}");
    assert!(!sealed.out().exists());

    // The same by the disk itself: the directory cannot be written to.
    std::fs::set_permissions(&sealed.dir, std::fs::Permissions::from_mode(0o500)).expect("mode");
    let err = sealed.export().expect_err("no mark");
    std::fs::set_permissions(&sealed.dir, std::fs::Permissions::from_mode(0o700)).expect("mode");
    assert!(!sealed.out().exists(), "{err}");
    assert!(!sealed.dir.join(MARK).exists());
    sealed.export().expect("the disk is well again");
}

/// A member whose voting stopped for its vote log or its execution layer has a
/// whole record: the lines of that stop refuse nothing.
#[test]
fn a_member_whose_voting_was_halted_by_a_fault_is_exported() {
    let whole = whole();
    let mut log = std::fs::read(&whole.sealed.logs()[0]).expect("log");
    for reason in ["vote_log", "commit_invalid"] {
        log.extend_from_slice(format!("ERROR n42::cl: voting halted; this node now only follows reason=\"{reason}\"\n").as_bytes());
    }
    std::fs::write(&whole.sealed.logs()[0], log).expect("log");
    assert_eq!(whole.sealed.export().expect("export").file.signed_up_to, 565);
}

/// A vote log on a disk that takes the view entered and not the Timeout in it.
#[derive(Debug)]
struct NoTimeouts(crate::FileVoteLog);

impl VoteLogWriter for NoTimeouts {
    fn record_vote(&self, view: u64, lock: &QuorumCertificate) -> ConsensusResult<()> {
        self.0.record_vote(view, lock)
    }

    fn record_commit_vote(&self, view: u64, lock: &QuorumCertificate) -> ConsensusResult<()> {
        self.0.record_commit_vote(view, lock)
    }

    fn record_view_with_timeouts(&self, view: u64, timeouts: u32) -> ConsensusResult<()> {
        self.0.record_view_with_timeouts(view, timeouts)
    }

    fn record_view_entry_with_timeouts(&self, view: u64, entry: &EntryCertificate, domain: QcDomain, timeouts: u32) -> ConsensusResult<()> {
        self.0.record_view_entry_with_timeouts(view, entry, domain, timeouts)
    }

    fn record_timeout(&self, _view: u64, _lock: &QuorumCertificate) -> ConsensusResult<()> {
        Err(n42_h2_consensus::ConsensusError::VoteLogFsync("the disk".to_owned()))
    }
}

/// A member joins view 580 on the Timeouts of f + 1 others, and the write of its
/// own Timeout fails. The view entered is on record, and `signed_up_to` and the
/// least floor cover it.
#[test]
fn a_view_joined_without_a_timeout_on_record_is_covered() {
    let whole = whole();
    let sealed = &whole.sealed;
    let member = member();
    let loaded = sealed.store().load().expect("load").expect("a record");
    let (tx, _rx) = tokio::sync::mpsc::channel(4096);
    let mut engine = ConsensusEngine::with_recovered_state_and_vote_log(
        ME,
        keys()[ME as usize].clone(),
        EpochManager::new(member.validators.clone()),
        60_000,
        120_000,
        tx,
        loaded.view,
        loaded.locked_qc,
        loaded.last_committed_qc,
        loaded.consecutive_timeouts,
        loaded.last_voted_view,
        loaded.last_commit_voted_view,
        Arc::new(NoTimeouts(sealed.store().vote_log().expect("log"))),
    );
    engine.enable_h2_v4_signing(member.identity);
    assert_eq!(engine.current_view(), 565);
    let mut results = Vec::new();
    for sender in (0..4u32).filter(|sender| *sender != ME).take(2) {
        let signature = member.signing.sign(&keys()[sender as usize], &member.signing.timeout_message(580));
        let timeout = TimeoutMessage { view: 580, high_qc: whole.lock.clone(), sender, signature };
        results.push(engine.process_event(ConsensusEvent::Message(ConsensusMessage::Timeout(timeout))).is_ok());
    }
    assert_eq!((results, engine.current_view()), (vec![true, false], 580), "joined, and its own Timeout not written");
    drop(engine);

    let (log, _) = sealed.store().raw_records().expect("whole");
    assert_eq!(log.expect("a log").last_vote_view, 565, "the Timeout is not on record");
    let exported = sealed.export().expect("export");
    assert_eq!((exported.file.signed_up_to, exported.file.signed_parts.entered), (580, Some(580)));
    let verified = read(&exported).verify(&member).expect("verified");
    assert!(verified.check_floor(&member, 580).is_err());
    verified.check_floor(&member, 581).expect("above the view joined");
}

#[test]
fn the_operators_floor_is_above_all_that_was_signed() {
    let whole = whole();
    let verified = read(&whole.sealed.export().expect("export")).verify(&member()).expect("verified");
    verified.check_floor(&member(), 566).expect("VAT(565)");
    let err = verified.check_floor(&member(), 565).expect_err("VAT(S) - 1");
    assert!(matches!(err, HandoverError::FloorTooLow { least: 566, view: 565, .. }), "{err}");

    // With rotation on timeout a TC enters the next tenure.
    let mut rotating = member();
    (rotating.tenure, rotating.rotate_from) = (12, Some(0));
    assert!(verified.check_floor(&rotating, 575).is_err());
    verified.check_floor(&rotating, 576).expect("the next tenure");

    // The lock's view counts by itself.
    let mut low = verified;
    low.signed_up_to = 10;
    assert!(matches!(low.check_floor(&member(), 563), Err(HandoverError::FloorTooLow { least: 564, view: 563, .. })));
}

#[test]
fn a_replacement_is_not_below_the_lock() {
    let whole = whole();
    let verified = read(&whole.sealed.export().expect("export")).verify(&member()).expect("verified");
    let give = |qc: &QuorumCertificate| verified.check_replacement(&member(), &encode_qc(qc).expect("encode"));
    let higher = qc(570, B256::repeat_byte(5), Domain::Commit);
    assert_eq!(give(&higher).expect("higher"), (higher.clone(), Domain::Commit));
    assert!(give(&whole.lock).is_ok(), "the lock itself");
    assert!(matches!(give(&qc(563, B256::repeat_byte(5), Domain::Commit)), Err(HandoverError::Lock(why)) if why.contains("another block")));
    assert!(matches!(give(&qc(562, B256::repeat_byte(5), Domain::Commit)), Err(HandoverError::ReplacementBelowLock { view: 562, lock: 563 })));
    let mut forged = higher;
    forged.view = 571;
    assert!(matches!(give(&forged), Err(HandoverError::QcDoesNotVerify { .. })));
}

#[path = "start_tests.rs"]
mod start_tests;
