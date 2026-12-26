// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The start of a new directory with a handover file ([`super::super::start`]).

use n42_h2_consensus::VoteFloor;

use super::*;
use crate::handover::seal::{read_used, Used};
use crate::handover::start::{store_blocks, HandedBlocks, HandedCommit, HandoverStart, HandoverStartPlan, HANDED_DIR};
use crate::persistence::{FloorStart, HandoverStep, StartPlan, VoteFloorRecord};

const EL: ElHead = ElHead { number: 9, view: Some(540) };
/// The view after a timeout of S, the least floor the file allows.
const F: u64 = 566;

fn profile1() -> Member {
    Member { profile1: true, ..member() }
}

fn counts(taken: HandoverStartPlan) -> (Handover, HandoverStart) {
    match taken {
        HandoverStartPlan::Counts(taken) => *taken,
        HandoverStartPlan::LeftOut { plan, .. } => panic!("left out: {plan:?}"),
    }
}

/// [`tree`] without what opening the store does: it makes `consensus.lock`.
fn records(dir: &Path) -> Tree {
    let mut there = tree(dir);
    there.remove(&dir.join(n42_h2_consensus::dir_lock::LOCK_FILE));
    there.remove(dir);
    there
}

/// A sealed directory's file and a new directory.
struct Move {
    whole: Whole,
    sealed: PathBuf,
    file: PathBuf,
    new: PathBuf,
}

impl Move {
    fn new() -> Self {
        let whole = whole();
        let file = export(&whole.sealed.dir, &whole.sealed.out(), &profile1(), &whole.sealed.logs(), 1).expect("export").path;
        let new = whole.sealed.root.path().join("new");
        std::fs::create_dir(&new).expect("dir");
        Self { sealed: whole.sealed.dir.clone(), whole, file, new }
    }

    fn store(&self) -> ConsensusStore {
        ConsensusStore::open(&self.new).expect("open").for_member(profile1().store_member().expect("member"))
    }

    fn plan(&self, floor: u64) -> Result<HandoverStartPlan, HandoverError> {
        self.store().check_handover_start(&profile1(), &self.file, &self.sealed, floor, None, EL)
    }

    /// A start that takes the file.
    fn check(&self, floor: u64) -> Result<(Handover, HandoverStart), HandoverError> {
        self.plan(floor).map(counts)
    }

    /// A start that leaves the file out, which writes nothing by itself.
    #[track_caller]
    fn left_out(&self, floor: u64) -> StartPlan {
        let before = records(&self.new);
        let taken = self.plan(floor).expect("starts");
        assert_eq!(records(&self.new), before, "nothing was written");
        let HandoverStartPlan::LeftOut { plan, warning } = taken else { panic!("the file counts") };
        assert!(warning.contains(&Handover::read(&self.file).expect("read").sha256.to_string()), "{warning}");
        *plan
    }

    /// The refusal of a start with `floor`, which leaves the directory as it was.
    fn refused(&self, floor: u64) -> String {
        let before = records(&self.new);
        let err = self.check(floor).map(drop).expect_err("refused").to_string();
        assert_eq!(records(&self.new), before, "nothing was written");
        err
    }

    fn log(&self) -> crate::persistence::FileVoteLog {
        self.store().vote_log().expect("log")
    }

    fn lock_on_disk(&self) -> QuorumCertificate {
        crate::persistence::looked_at(&self.new, |store| store.load().expect("load").expect("a record").locked_qc)
    }

    fn plain(&self, floor: Option<u64>) -> StartPlan {
        self.store().check_start_rules(floor, EL).expect("starts")
    }

    fn engine(&self) -> ConsensusEngine {
        let log = Arc::new(self.store().vote_log().expect("log"));
        let (tx, rx) = tokio::sync::mpsc::channel(64);
        // Nobody reads the output; the channel has to stay open.
        std::mem::forget(rx);
        let epochs = EpochManager::new(member().validators);
        let mut engine = ConsensusEngine::with_epoch_manager_and_vote_log(ME, keys()[ME as usize].clone(), epochs, 1_000, 4_000, tx, log);
        engine.enable_h2_v4_signing(member().identity);
        engine
    }

    /// The whole start.
    fn start(&self, floor: u64) -> ConsensusEngine {
        let (handover, start) = self.check(floor).expect("starts");
        self.store().begin_start(&start.plan).expect("written");
        store_blocks(&handover, &profile1(), &self.new).expect("the blocks");
        let mut engine = self.engine();
        let FloorStart::AbstainUnder(floor) = start.plan.floor else { panic!("{:?}", start.plan.floor) };
        engine.abstain_under_given_floor(floor).expect("the floor");
        engine.take_handed_lock(&start.lock, start.domain).expect("the lock");
        engine
    }

    fn record(&self) -> VoteFloorRecord {
        crate::persistence::looked_at(&self.new, |store| store.vote_floor().expect("the record"))
    }
}

/// A move of a member that has halted on the committed block of its file.
fn halted_move() -> (Move, crate::handover::halt::TakenHalt) {
    let whole = whole();
    halted_on(&whole.sealed.dir, &whole.commit, Some(10), member().identity.chain_id);
    let (sealed, out) = (whole.sealed.dir.clone(), whole.sealed.out());
    let file = crate::handover::export_halted(&sealed, &out, &profile1(), &whole.sealed.logs(), 1, Some(whole.commit.hash), |_| ()).expect("export").path;
    let new = whole.sealed.root.path().join("new");
    std::fs::create_dir(&new).expect("dir");
    let sha = Handover::read(&file).expect("read").sha256;
    let halt = crate::handover::halt::TakenHalt { file: sha, block: whole.commit.hash, height: 10, qc: Some(qc(547, whole.commit.hash, Domain::Commit)) };
    (Move { sealed, whole, file, new }, halt)
}

/// The halt is in the new directory before anything else of the file, a start made
/// again keeps it, and one after its end does not bring it back.
#[test]
fn the_halt_of_the_file_goes_on_in_the_new_directory() {
    use crate::handover::halt::{end, standing, ENDED_FILE, HALT_FILE};
    let (moved, halt) = halted_move();
    let (_, start) = moved.check(F).expect("starts");
    assert_eq!(standing(&moved.new), Ok(None), "the check writes nothing");
    // The first write after it fails: the halt is there, and nothing else.
    let temp = moved.new.join("handover-start.tmp");
    std::fs::create_dir(&temp).expect("in the way");
    moved.store().begin_start(&start.plan).expect_err("not written");
    assert_eq!((standing(&moved.new), moved.store().handover_mark().expect("read")), (Ok(Some(halt.clone())), None));
    std::fs::remove_dir(&temp).expect("removed");
    for _ in 0..2 {
        drop(moved.start(F));
        assert_eq!(standing(&moved.new), Ok(Some(halt.clone())));
    }
    end(&moved.new).expect("noted");
    drop(moved.start(F));
    assert_eq!(standing(&moved.new), Ok(None));
    assert!(moved.new.join(ENDED_FILE).exists() && !moved.new.join(HALT_FILE).exists());
    // The file of a member that has not halted brings none.
    let moved = Move::new();
    drop(moved.start(F));
    assert_eq!(standing(&moved.new), Ok(None));
}

/// After each step a stop leaves a member that abstains with that floor, with
/// or without it in the command, and the start with the file can be made again.
#[test]
fn a_stop_after_each_step_leaves_a_member_that_abstains() {
    let given = VoteFloorRecord::Given { floor: F, barred: false };
    let moved = Move::new();
    let (handover, start) = moved.check(F).expect("starts");
    assert!(!moved.new.join(LOG).exists(), "the check writes nothing");

    moved.store().begin_start(&start.plan).expect("written");
    for step in ["the floor", "the blocks"] {
        if step == "the blocks" {
            assert_eq!(store_blocks(&handover, &profile1(), &moved.new).expect("the blocks"), 2);
        }
        assert_eq!(moved.record(), given, "after {step}");
        for floor in [None, Some(F), Some(F - 1)] {
            assert_eq!(moved.plain(floor).floor, FloorStart::AbstainUnder(F), "after {step}");
        }
        assert_eq!(moved.check(F).expect("again").1.plan.floor, FloorStart::AbstainUnder(F));
    }

    let mut engine = moved.engine();
    engine.abstain_under_given_floor(F).expect("the floor");
    engine.take_handed_lock(&start.lock, start.domain).expect("the lock");
    assert_eq!((engine.vote_floor(), engine.locked_qc()), (&VoteFloor::Handed(F), &moved.whole.lock));
    assert_eq!(engine.current_view(), 564, "the view after the lock's");
    drop(engine);
    assert_eq!(moved.record(), VoteFloorRecord::Handed(F));
    assert_eq!(moved.plain(None).floor, FloorStart::AbstainForLock(F));
    assert_eq!(moved.plain(Some(F)).floor, FloorStart::AbstainForLock(F));
    assert_eq!(moved.plain(Some(F + 5)).floor, FloorStart::AbstainForLock(F + 5), "only raised");
    let plain = moved.plain(Some(F + 5));
    moved.store().begin_start(&plain).expect("written");
    assert_eq!(moved.record(), VoteFloorRecord::Handed(F + 5));
    let loaded = moved.store().load().expect("load").expect("a record");
    assert_eq!((loaded.locked_qc, loaded.last_voted_view, loaded.last_commit_voted_view), (moved.whole.lock.clone(), 0, 0));

    // Again with the file: the floor stays, and so does the lock.
    let engine = moved.start(F);
    assert_eq!((engine.vote_floor(), engine.locked_qc()), (&VoteFloor::Handed(F + 5), &moved.whole.lock));
}

/// A write that fails takes nothing into force that a restart would not find.
#[test]
fn the_lock_is_on_the_disk_before_the_floor_beside_it() {
    let moved = Move::new();
    let (_, start) = moved.check(F).expect("starts");
    moved.store().begin_start(&start.plan).expect("written");
    let mut engine = moved.engine();
    engine.abstain_under_given_floor(F).expect("the floor");
    // The last write, of the floor file, fails: its temporary file cannot be made.
    let temp = moved.new.join("vote-floor.tmp");
    std::fs::create_dir(&temp).expect("in the way");
    engine.take_handed_lock(&start.lock, start.domain).expect_err("not recorded");
    assert_eq!(engine.vote_floor(), &VoteFloor::Given(F));
    assert_eq!(moved.record(), VoteFloorRecord::Given { floor: F, barred: false });
    assert_eq!(moved.lock_on_disk(), moved.whole.lock, "the lock was written before");
    std::fs::remove_dir(&temp).expect("removed");
    engine.take_handed_lock(&start.lock, start.domain).expect("taken");
    assert_eq!(moved.record(), VoteFloorRecord::Handed(F));
}

/// The records themselves lower no floor, whoever calls them, and a handed floor
/// takes the place of a given one only.
#[test]
fn the_records_only_rise() {
    let moved = Move::new();
    let log = moved.store().vote_log().expect("log");
    log.record_handed_floor(F).expect_err("no given floor is there");
    assert_eq!(moved.record(), VoteFloorRecord::Absent);
    log.record_given_floor(F).expect("written");
    log.record_given_floor(F - 9).expect("nothing to do");
    assert_eq!(moved.record(), VoteFloorRecord::Given { floor: F, barred: false });
    log.record_handed_floor(F - 9).expect("written");
    assert_eq!(moved.record(), VoteFloorRecord::Handed(F));
}

#[test]
fn a_start_is_refused_with_nothing_written() {
    let moved = Move::new();
    for floor in [0, 1, F - 1] {
        assert!(moved.refused(floor).contains("needs at least"), "floor {floor}");
    }
    // Off profile 1 a floor ends the abstention at once.
    let err = moved.store().check_handover_start(&member(), &moved.file, &moved.sealed, F, None, EL).map(drop).expect_err("refused");
    assert!(err.to_string().contains("profile 1"), "{err}");
    // Another member.
    let other = Member { index: 1, ..profile1() };
    let err = moved.store().check_handover_start(&other, &moved.file, &moved.sealed, F, None, EL).map(drop).expect_err("refused");
    assert!(matches!(err, HandoverError::Foreign { .. }), "{err}");
    // The execution layer's head is above the floor.
    let ahead = ElHead { number: 9, view: Some(F) };
    assert!(moved.store().check_handover_start(&profile1(), &moved.file, &moved.sealed, F, None, ahead).is_err());

    // The file in the directory itself.
    let inside = moved.new.join("handover");
    std::fs::create_dir(&inside).expect("dir");
    for file in std::fs::read_dir(moved.file.parent().expect("dir")).expect("files").flatten() {
        std::fs::copy(file.path(), inside.join(file.file_name())).expect("copied");
    }
    let within = Move { file: inside.join(moved.file.file_name().expect("name")), ..moved };
    assert!(within.refused(F).contains("keep it outside"));

    // The sealed directory itself.
    let moved = Move::new();
    let sealed = Move { new: moved.whole.sealed.dir.clone(), ..moved };
    assert!(sealed.refused(F).contains("a handover file was written from this directory"));

    // A halt.
    let moved = Move::new();
    for halt in halts() {
        leave_halt(&moved.new, &halt);
        let why = moved.refused(F);
        assert!(why.contains("halted"), "{halt:?}: {why}");
        for file in &halt.0 {
            std::fs::remove_file(moved.new.join(file)).expect("removed");
        }
    }
    moved.check(F).expect("without them it starts");

    // A loss.
    let moved = Move::new();
    drop(moved.start(F));
    std::fs::remove_file(moved.new.join(LOG)).expect("lost");
    assert!(moved.refused(F).contains("lost"));
}

/// A block file that does not match stops the start before the first write.
#[test]
fn a_damaged_block_of_the_file_refuses_the_start() {
    let moved = Move::new();
    let dir = moved.file.parent().expect("dir");
    let block = std::fs::read_dir(dir).expect("files").flatten().map(|file| file.path()).find(|path| path != &moved.file).expect("a block");
    let mut raw = std::fs::read(&block).expect("read");
    *raw.last_mut().expect("bytes") ^= 1;
    std::fs::write(&block, raw).expect("write");
    assert!(moved.refused(F).contains("checksum"));
}

/// The vote log without the lock that was written before the floor record is an
/// older one.
#[test]
fn a_handed_floor_without_its_lock_is_a_loss() {
    let moved = Move::new();
    let (_, start) = moved.check(F).expect("starts");
    moved.store().begin_start(&start.plan).expect("written");
    let old = std::fs::read(moved.new.join(LOG)).expect("read");
    drop(moved.start(F));
    std::fs::write(moved.new.join(LOG), old).expect("put back");
    assert_eq!(moved.plain(None).floor, FloorStart::AbstainAfterLoss(F));
}

/// The certificate given in the lock's place is the one that is taken, a
/// `CommitQC` too.
#[test]
fn a_higher_certificate_is_taken_in_the_locks_place() {
    let moved = Move::new();
    let higher = qc(570, B256::repeat_byte(5), Domain::Commit);
    let encoded = encode_qc(&higher).expect("encode");
    let (_, start) = counts(moved.store().check_handover_start(&profile1(), &moved.file, &moved.sealed, 580, Some(&encoded), EL).expect("starts"));
    moved.store().begin_start(&start.plan).expect("written");
    let mut engine = moved.engine();
    engine.abstain_under_given_floor(580).expect("the floor");
    engine.take_handed_lock(&start.lock, start.domain).expect("the lock");
    assert_eq!((engine.locked_qc(), engine.current_view()), (&higher, 571));
    assert_eq!(moved.lock_on_disk(), higher);
}

/// A kept block that is damaged later is not used, and stops nothing.
#[test]
fn a_damaged_kept_block_is_left_out() {
    let moved = Move::new();
    drop(moved.start(F));
    let blocks = HandedBlocks::load(&moved.new, &profile1());
    let (middle, top) = (&moved.whole.middle, &moved.whole.top);
    assert_eq!((blocks.len(), blocks.parent(&top.hash)), (2, Some(middle.hash)));
    assert_eq!(blocks.body(&top.hash).as_ref(), Some(&top.body));
    let file = moved.new.join(HANDED_DIR).join(format!("{:x}.block", top.hash));
    // Another block's body under this name.
    std::fs::write(&file, &middle.body).expect("write");
    assert_eq!(blocks.body(&top.hash), None, "read again when it is used");
    let blocks = HandedBlocks::load(&moved.new, &profile1());
    assert_eq!((blocks.len(), blocks.parent(&middle.hash).is_some()), (1, true));
    assert!(HandedBlocks::load(&moved.whole.sealed.dir, &profile1()).is_empty(), "a directory without any");
    assert_eq!(moved.plain(None).floor, FloorStart::AbstainForLock(F));
}

/// A member that still waits for its lock's block gives no handover file.
#[test]
fn a_member_that_waits_for_its_lock_is_not_handed_over() {
    let moved = Move::new();
    drop(moved.start(F));
    let out = moved.whole.sealed.root.path().join("second");
    let err = export(&moved.new, &out, &profile1(), &moved.whole.sealed.logs(), 1).expect_err("refused").to_string();
    assert!(err.contains("the block of its handed lock"), "{err}");
}

/// An ordinary record of an earlier time, and a file whose floor is far above
/// it: the start is refused, whatever the rest of the command says.
#[test]
fn an_older_record_does_not_leave_the_file_out() {
    let moved = Move::new();
    moved.store().vote_log().expect("log").record_vote(100, &qc(99, B256::repeat_byte(4), Domain::Prepare)).expect("a vote");
    assert_eq!(moved.plain(None).floor, FloorStart::None, "an ordinary member");
    for floor in [F, F + 500] {
        let why = moved.refused(floor);
        assert!(why.contains("has passed view 99, not the vote floor"), "{why}");
    }
}

/// The file is left out from the view on in which the record has passed the
/// floor, and not one view before.
#[test]
fn the_file_is_left_out_once_the_record_has_passed_the_floor() {
    let moved = Move::new();
    moved.log().record_vote(90, &moved.whole.lock).expect("a vote");
    // In view F the member may still vote in F.
    moved.log().record_view(F).expect("a view");
    assert!(moved.refused(F).contains(&format!("has passed view {}, not", F - 1)));
    moved.log().record_view(F + 1).expect("a view");
    let plan = moved.left_out(F);
    assert_eq!((plan.floor, plan.left_out), (FloorStart::None, Some(F)));
    assert!(moved.refused(F + 1).contains(&format!("has passed view {F}, not")));
    // Both votes of a view given leave it behind as well.
    moved.log().record_timeout(F + 1, &moved.whole.lock).expect("a timeout");
    assert_eq!(moved.left_out(F + 1).floor, FloorStart::Floor(F + 1), "not below any view named: it is taken");
    assert!(moved.refused(F + 2).contains("not the vote floor"));
}

/// A floor in force says how far the key may have signed, not what it is locked
/// on.
#[test]
fn a_floor_without_the_lock_does_not_leave_the_file_out() {
    let moved = Move::new();
    moved.log().record_vote(100, &qc(99, B256::repeat_byte(4), Domain::Prepare)).expect("a vote");
    assert_eq!(moved.store().floor_start(Some(F), EL).expect("taken"), FloorStart::Floor(F));
    assert!(moved.refused(F).contains("does not cover the handed one of view 563"));
    moved.log().record_vote(101, &qc(563, B256::repeat_byte(4), Domain::Prepare)).expect("a vote");
    // Another block of the lock's view: both are named, and what the record is.
    let why = moved.refused(F);
    let held = format!("(of view 563, block {}) does not cover", B256::repeat_byte(4));
    let handed = format!("the handed one of view 563, block {}", moved.whole.lock.block_hash);
    for part in [held.as_str(), handed.as_str(), "stale lock", "counts as LOST", "with these flags, others or none"] {
        assert!(why.contains(part), "{part:?} is not in {why:?}");
    }
    for part in ["start it", "start the member", "restart"] {
        assert!(!why.contains(part), "{part:?} is in {why:?}");
    }
    moved.log().record_vote(102, &qc(564, B256::repeat_byte(5), Domain::Prepare)).expect("a vote");
    assert_eq!(moved.left_out(F).floor, FloorStart::Floor(F));
    // The certificate given in the lock's place is the one to cover.
    let later = encode_qc(&qc(565, B256::repeat_byte(6), Domain::Prepare)).expect("encode");
    let err = moved.store().check_handover_start(&profile1(), &moved.file, &moved.sealed, F, Some(&later), EL).map(drop).expect_err("refused");
    assert!(err.to_string().contains("the handed one of view 565"), "{err}");
}

/// The same command again: it counts while the member waits for the lock's
/// block, is left out once that has ended, and is refused when the record is gone.
#[test]
fn the_same_command_again_starts_the_same_member() {
    let moved = Move::new();
    drop(moved.start(F));
    drop(moved.start(F));
    assert_eq!(moved.record(), VoteFloorRecord::Handed(F));
    // As the end of the abstention writes it.
    moved.store().vote_log().expect("log").record_vote_floor(F).expect("settled");
    let plan = moved.left_out(F);
    assert_eq!((plan.floor, plan.evidence.passed), (FloorStart::Floor(F), F));
    std::fs::remove_file(moved.new.join(LOG)).expect("lost");
    assert!(moved.refused(F).contains("was finished here"));
}

/// The same member's file with another `created_at`, and a checksum that fits
/// it.
fn another_file(moved: &Move) -> PathBuf {
    let from = moved.file.parent().expect("dir");
    let out = moved.whole.sealed.root.path().join("another");
    std::fs::create_dir(&out).expect("dir");
    for file in std::fs::read_dir(from).expect("files").flatten() {
        std::fs::copy(file.path(), out.join(file.file_name())).expect("copied");
    }
    let path = out.join(moved.file.file_name().expect("name"));
    let mut value: Value = serde_json::from_slice(&std::fs::read(&path).expect("json")).expect("json");
    value["created_at"] = json!(2);
    value["checksum"] = json!(crate::handover::format::checksum(&value).expect("a checksum").to_string());
    std::fs::write(&path, serde_json::to_vec(&value).expect("json")).expect("write");
    path
}

/// Stopped after any write between the two marks: the same file goes on, another
/// one is refused, and a plain start abstains.
#[test]
fn a_start_cut_off_goes_on_with_the_same_file_only() {
    use crate::persistence::write_cut;
    let moved = Move::new();
    let another = Move { file: another_file(&moved), new: moved.new.clone(), sealed: moved.sealed.clone(), whole: whole() };
    assert_ne!(Handover::read(&moved.file).expect("read").sha256, Handover::read(&another.file).expect("read").sha256);
    let given = |what: &str| assert!(another.refused(F).contains("SHA-256"), "{what}");
    given("nothing has begun");
    let goes_on = |what: &str| {
        given(what);
        assert!(matches!(moved.check(F).expect("goes on").1.plan.floor, FloorStart::AbstainUnder(F)), "{what}");
        for floor in [None, Some(F)] {
            assert!(moved.plain(floor).floor.abstains(), "{what}, {floor:?}");
        }
    };
    let mark = || moved.store().handover_mark().expect("read").expect("a mark").step;

    // The first write says only that this build has started here.
    let (_, first) = moved.check(F).expect("starts");
    write_cut::after(Some(1));
    moved.store().begin_start(&first.plan).expect_err("cut off");
    write_cut::after(None);
    assert!(moved.store().handover_mark().expect("read").is_none() && moved.record() == VoteFloorRecord::Absent);
    assert!(crate::persistence::an_earlier_build_refuses(&moved.new));
    given("the first write");

    // The start's own writes, one more at each try: the mark, the log, the floor,
    // the abstention, the note in the sealed directory. The mark again is the last.
    let (handover, start) = moved.check(F).expect("starts");
    for writes in 1..6 {
        write_cut::after(Some(1));
        moved.store().begin_start(&start.plan).expect_err("cut off");
        write_cut::after(None);
        goes_on(&format!("write {writes}"));
        assert_eq!(mark(), HandoverStep::Begun, "write {writes}");
        assert_eq!(moved.note().is_some(), writes == 5, "write {writes}");
        assert!(moved.plain(None).is_held() && !moved.check(F).expect("goes on").1.plan.is_held(), "write {writes}");
        // Nothing ends the abstention here, whatever asks for it.
        if moved.new.join(LOG).exists() {
            moved.store().vote_log().expect("log").record_vote_floor(F).expect_err("not in force");
        }
    }
    moved.store().begin_start(&start.plan).expect("written");
    assert_eq!(mark(), HandoverStep::Noted);
    assert!(!moved.plain(None).is_held(), "from here on a commit above the floor may end it");
    goes_on("the floor");
    // One block of two.
    store_blocks(&handover, &profile1(), &moved.new).expect("the blocks");
    let block = moved.new.join(HANDED_DIR).join(format!("{:x}.block", moved.whole.top.hash));
    std::fs::rename(&block, block.with_extension("tmp")).expect("not there yet");
    goes_on("a block");
    let mut engine = moved.engine();
    engine.abstain_under_given_floor(F).expect("the floor");
    write_cut::after(Some(0));
    engine.take_handed_lock(&start.lock, start.domain).expect_err("cut off");
    write_cut::after(None);
    drop(engine);
    goes_on("the lock");
    let mut engine = moved.engine();
    engine.abstain_under_given_floor(F).expect("the floor");
    engine.take_handed_lock(&start.lock, start.domain).expect("the lock");
    drop(engine);
    goes_on("the lock beside the floor");
    assert_eq!(mark(), HandoverStep::Noted);

    // The end: the mark, then the floor in force.
    let log = moved.log();
    write_cut::after(Some(0));
    log.record_vote_floor(F).expect_err("cut off");
    write_cut::after(Some(1));
    log.record_vote_floor(F).expect_err("cut off");
    write_cut::after(None);
    drop(log);
    assert_eq!(mark(), HandoverStep::Finished, "before the floor is in force");
    goes_on("the mark of the end");
    // Nor is the sealed directory needed any more, or the note in it.
    let away = moved.sealed.with_extension("away");
    std::fs::rename(&moved.sealed, &away).expect("away");
    let again = moved.check(F).expect("goes on to the end").1.plan;
    moved.store().begin_start(&again).expect("nothing to note");
    assert!(moved.check(F - 1).is_err() && moved.check(F + 1).is_ok());
    std::fs::rename(&away, &moved.sealed).expect("back");
    moved.log().record_vote_floor(F).expect("settled");
    assert_eq!(moved.left_out(F).floor, FloorStart::Floor(F));
    // Another file says nothing new now: it is left out, and both are named.
    another.left_out(F);
    let HandoverStartPlan::LeftOut { warning, .. } = another.plan(F).expect("starts") else { panic!("the file counts") };
    let begun = Handover::read(&moved.file).expect("read").sha256;
    assert!(warning.contains(&format!("started with: {begun}")), "{warning}");
}

/// After the end the member signs: a record lost since then is not begun again
/// with the file.
#[test]
fn a_finished_start_is_not_made_again_beside_a_lost_record() {
    let moved = Move::new();
    drop(moved.start(F));
    moved.store().vote_log().expect("log").record_vote_floor(F).expect("settled");
    for file in [LOG, "vote-floor.bin", "vote-abstain.bin"] {
        std::fs::remove_file(moved.new.join(file)).expect("lost");
    }
    assert!(moved.refused(F).contains("was finished here"));
    assert!(moved.plain(None).floor.abstains());
}

/// A waiting member whose mark cannot be read, or is gone, is not started, with the
/// file or without it.
#[test]
fn a_waiting_member_without_its_mark_is_not_started() {
    let moved = Move::new();
    drop(moved.start(F));
    let mark = moved.new.join("handover-start.bin");
    std::fs::write(&mark, b"N42HSTR4").expect("cut");
    assert!(moved.refused(F).contains("does not name the handover file"));
    std::fs::remove_file(&mark).expect("gone");
    assert!(moved.refused(F).contains("was started with a handover file"));
    for floor in [None, Some(0), Some(F), Some(F + 9)] {
        let err = moved.store().check_start_rules(floor, EL).expect_err("no mark");
        assert!(err.to_string().contains("was started with a handover file"), "{floor:?}: {err}");
    }
}

/// The mark goes onto no record that the file was refused beside.
#[test]
fn an_older_record_gets_no_mark() {
    let moved = Move::new();
    moved.store().vote_log().expect("log").record_vote(100, &qc(99, B256::repeat_byte(4), Domain::Prepare)).expect("a vote");
    moved.refused(F);
    assert_eq!(moved.store().handover_mark().expect("read"), None);
}

impl Move {
    /// Another new directory for the same file.
    fn second(&self, name: &str) -> Self {
        let new = self.whole.sealed.root.path().join(name);
        std::fs::create_dir(&new).expect("dir");
        Self { whole: whole(), sealed: self.sealed.clone(), file: self.file.clone(), new }
    }

    fn note(&self) -> Option<Used> {
        read_used(&self.sealed).expect("read")
    }

    fn token(&self) -> B256 {
        self.store().handover_mark().expect("read").expect("a mark").token
    }
}

const DEAD: &str = "The file is dead";

/// One directory takes the file, no second one, and none that is made anew at
/// the same path. No further file is written either.
#[test]
fn a_file_is_taken_by_one_directory() {
    let moved = Move::new();
    let second = moved.second("second");
    second.check(F).expect("nobody took it yet");
    drop(moved.start(F));
    assert_eq!(moved.note(), Some(Used { file: Handover::read(&moved.file).expect("read").sha256, token: moved.token() }));
    assert!(second.refused(F).contains(DEAD));

    let sealed = &moved.whole.sealed;
    let before = tree(&sealed.dir);
    let err = export(&sealed.dir, &sealed.root.path().join("again"), &profile1(), &sealed.logs(), 1).expect_err("refused");
    assert!(matches!(err, HandoverError::Used), "{err}");
    assert_eq!(tree(&sealed.dir), before);

    std::fs::rename(&moved.new, moved.new.with_extension("lost")).expect("lost");
    std::fs::create_dir(&moved.new).expect("made anew");
    let why = moved.refused(F);
    for part in [DEAD, "counts as LOST", "section 10"] {
        assert!(why.contains(part), "{part:?} is not in {why:?}");
    }
    // The token of another directory is not this one's.
    let mark = crate::persistence::HandoverMark {
        file: Handover::read(&moved.file).expect("read").sha256,
        token: B256::repeat_byte(7),
        floor: F,
        signed_up_to: 565,
        step: HandoverStep::Begun,
        ended_under: None,
    };
    crate::persistence::write_handover_mark(&moved.new, mark).expect("written");
    assert!(moved.refused(F).contains(DEAD));
}

/// Stopped between the mark and the note, or between the note and the mark that
/// says so: nothing is taken over, and the same directory goes on. From the note
/// on no other one can, and before it the first one to make it does.
#[test]
fn a_stop_around_the_note_of_use_keeps_one_directory() {
    use crate::persistence::write_cut;
    let cut = |of: &Move, writes: usize| {
        let (_, start) = of.check(F).expect("starts");
        write_cut::after(Some(writes));
        of.store().begin_start(&start.plan).expect_err("cut off");
        write_cut::after(None);
        assert!(!of.new.join(HANDED_DIR).exists(), "nothing was taken over");
    };
    let moved = Move::new();
    let second = moved.second("second");
    cut(&moved, 5);
    let token = moved.token();
    assert_eq!((moved.note(), moved.record()), (None, VoteFloorRecord::Given { floor: F, barred: false }), "the floor comes before the note");
    cut(&moved, 1);
    let noted = moved.note().expect("the note");
    assert_eq!((noted.token, moved.token()), (token, token), "one token for the directory");
    assert!(second.refused(F).contains(DEAD));
    drop(moved.start(F));
    assert_eq!((moved.record(), moved.note()), (VoteFloorRecord::Handed(F), Some(noted)));

    // Another one makes the note between the two.
    let moved = Move::new();
    let second = moved.second("second");
    let (_, late) = moved.check(F).expect("starts");
    cut(&moved, 2);
    drop(second.start(F));
    assert!(moved.refused(F).contains(DEAD));
    moved.store().begin_start(&late.plan).expect_err("a start that looked before");
    assert!(moved.plain(None).is_held() && !moved.new.join(HANDED_DIR).exists(), "the other one has the file");
    assert_eq!(moved.note().map(|note| note.token), Some(second.token()));
}

/// A start without the file, on a directory whose start with it was cut off
/// before the old one was seen to name it: the engine has no end for its
/// abstention, and the operator is told what goes on.
#[test]
fn a_start_without_the_file_is_held_until_the_note() {
    use crate::member_start::{MemberStart, StartAs};
    use crate::persistence::write_cut;
    let moved = Move::new();
    let (_, start) = moved.check(F).expect("starts");
    for (writes, held) in [(5, true), (1, true), (1, false)] {
        write_cut::after(Some(writes));
        assert_eq!(moved.store().begin_start(&start.plan).is_err(), held);
        write_cut::after(None);
        let plain = MemberStart::check(&moved.store(), StartAs::Plain(None), EL).expect("starts");
        let told = plain.warnings().iter().any(|line| line.contains("the start with the same --consensus.handover"));
        assert_eq!(told, held);
        let mut engine = moved.engine();
        plain.set_floor(&mut engine).expect("the floor");
        assert_eq!(engine.vote_floor(), &VoteFloor::Given(F));
        let ended = engine.set_vote_floor(F);
        if held {
            assert!(ended.expect_err("held").to_string().contains("of this start does not end"));
        } else {
            ended.expect("it may end");
        }
    }
}

/// The floor of the command may rise from one start to the next and is on the
/// disk before anything else; a lower one is refused, both named.
#[test]
fn the_floor_beside_the_file_only_rises() {
    use crate::persistence::write_cut;
    let moved = Move::new();
    drop(moved.start(F));
    let (_, higher) = moved.check(F + 9).expect("a higher one");
    write_cut::after(Some(1));
    moved.store().begin_start(&higher.plan).expect_err("cut off");
    write_cut::after(None);
    let mark = moved.store().handover_mark().expect("read").expect("a mark");
    assert_eq!((mark.floor, mark.step), (F + 9, HandoverStep::Noted));
    for floor in [F, F + 8] {
        let why = moved.refused(floor);
        assert!(why.contains(&floor.to_string()) && why.contains(&(F + 9).to_string()), "{why}");
    }
    drop(moved.start(F + 9));
    assert_eq!(moved.record(), VoteFloorRecord::Handed(F + 9));
}

/// A commit above the floor may end the abstention before the lock is taken,
/// once the sealed directory names this one: the record of the start says so.
#[test]
fn a_commit_closes_the_handover_too() {
    let moved = Move::new();
    let (_, start) = moved.check(F).expect("starts");
    moved.store().begin_start(&start.plan).expect("written");
    moved.store().vote_log().expect("log").record_vote_floor(F + 3).expect("settled");
    let mark = moved.store().handover_mark().expect("read").expect("a mark");
    assert_eq!(mark.step, HandoverStep::FinishedByCommit);
    assert_eq!(moved.plain(None).floor, FloorStart::Floor(F + 3));
}

/// The file goes into a new, empty directory only: every file of a consensus
/// directory is in its way, and what a bundle import leaves is not.
#[test]
fn the_file_goes_into_an_empty_directory_only() {
    use n42_h2_consensus::{OwnKeyRecord, OwnKeyState};
    let refused = |what: &str, left: &dyn Fn(&Move)| {
        let moved = Move::new();
        left(&moved);
        let why = moved.refused(F);
        assert!(why.contains("new, empty directory") && why.contains("same file"), "{what}: {why}");
        assert_eq!((moved.note(), moved.store().handover_mark().expect("read")), (None, None), "{what}");
    };
    refused("an abstention", &|moved| {
        let plain = moved.plain(None);
        moved.store().begin_start(&plain).expect("written");
    });
    refused("a given floor", &|moved| {
        let plain = moved.plain(Some(F));
        moved.store().begin_start(&plain).expect("written");
    });
    refused("a new log", &|moved| {
        let plain = moved.plain(None);
        moved.store().begin_start(&plain).expect("written");
        for file in ["vote-floor.bin", "vote-abstain.bin"] {
            std::fs::remove_file(moved.new.join(file)).expect("removed");
        }
    });
    refused("a request", &|moved| std::fs::write(moved.new.join("vote-floor-request"), format!("N42-VOTE-FLOOR-REQUEST {F}\n")).expect("written"));
    refused("a message of the key", &|moved| {
        let record = OwnKeyRecord { state: OwnKeyState::CameBack, view: 3, counted: false, messages: Vec::new(), floor_lost: false };
        std::fs::write(moved.new.join("own-key.json"), serde_json::to_vec(&record).expect("json")).expect("written");
    });

    // Blocks of a file and no mark: no start at all.
    let moved = Move::new();
    std::fs::create_dir(moved.new.join(HANDED_DIR)).expect("made");
    assert!(moved.refused(F).contains("was started with a handover file"));

    // The bundle's own files, unused.
    let moved = Move::new();
    std::fs::write(moved.new.join(crate::first_start::NEXT_BLOCK_FILE), b"as imported").expect("written");
    moved.check(F).expect("starts");
}

/// A file that is named and cannot be read refuses the start, which says what to
/// do with the command.
#[test]
fn an_unreadable_file_is_to_be_taken_out_of_the_command() {
    let moved = Move::new();
    drop(moved.start(F));
    std::fs::remove_file(&moved.file).expect("gone");
    let why = moved.refused(F);
    for part in ["cannot be read", "take --consensus.handover, --consensus.handover-sealed and --consensus.handover-qc out of"] {
        assert!(why.contains(part), "{part:?} is not in {why:?}");
    }
    assert_eq!(moved.plain(None).floor, FloorStart::AbstainForLock(F), "without it the member goes on");
}

fn key_heard_in(moved: &Move, view: u64) {
    use n42_h2_consensus::{OwnKeyRecord, OwnKeyState};
    let record = OwnKeyRecord { state: OwnKeyState::Waits, view, counted: true, messages: Vec::new(), floor_lost: false };
    moved.store().vote_log().expect("log").record_own_key(&record).expect("written");
}

/// A start with the file, cut off before the note.
fn begun() -> Move {
    let moved = Move::new();
    let (_, start) = moved.check(F).expect("starts");
    crate::persistence::write_cut::after(Some(5));
    moved.store().begin_start(&start.plan).expect_err("cut off");
    crate::persistence::write_cut::after(None);
    assert!(moved.plain(None).is_held());
    moved
}

/// A start cut off before the note, and then a message of the key: nothing ends
/// the wait but the same file with a floor above that view. A floor at it, a
/// lower one and another file are refused; the refusal and the warning name the
/// least floor.
#[test]
fn a_held_start_that_heard_its_key_goes_on_above_it() {
    const HEARD: u64 = F + 40;
    let moved = begun();
    let same = "until the start with the same --consensus.handover, ";
    assert!(moved.plain(None).held_warning().expect("held").contains(same));
    key_heard_in(&moved, HEARD);
    let warning = moved.plain(None).held_warning().expect("held");
    for part in [&*format!("in view {HEARD}"), &*format!("{} or higher", HEARD + 1), "the same --consensus.handover", "never below"] {
        assert!(warning.contains(part), "{part:?} is not in {warning:?}");
    }
    for floor in [F, HEARD - 1, HEARD] {
        let why = moved.refused(floor);
        assert!(why.contains(&format!("in view {HEARD}")) && why.contains(&format!("a floor of {} or higher", HEARD + 1)), "{why}");
        assert_eq!(moved.plain(Some(floor)).floor, FloorStart::AbstainUnder(HEARD), "without the file it does nothing");
    }
    let another = Move { file: another_file(&moved), new: moved.new.clone(), sealed: moved.sealed.clone(), whole: whole() };
    for floor in [HEARD, HEARD + 1] {
        assert!(another.refused(floor).contains("another handover file"));
    }
    assert_eq!(moved.check(HEARD + 1).expect("goes on").1.plan.floor, FloorStart::AbstainUnder(HEARD + 1));

    // A view that the member has followed the others to is named as well.
    moved.store().vote_log().expect("log").record_view(HEARD + 9).expect("a view");
    assert!(moved.refused(HEARD).contains(&format!("a floor of {} or higher", HEARD + 10)));
    moved.refused(HEARD + 1);
    moved.check(HEARD + 10).expect("goes on");
}

/// The higher floor is on the disk before anything else. Wherever that start is
/// cut off it can be made again, nothing lower is taken, and what was heard
/// stays on record, counted. From the note on the wait has an end again, which
/// is not the lock's block.
#[test]
fn a_start_that_goes_on_above_its_key_can_be_cut_off_anywhere() {
    use crate::persistence::write_cut;
    const HEARD: u64 = F + 40;
    for writes in 0.. {
        let moved = begun();
        key_heard_in(&moved, HEARD);
        let (_, start) = moved.check(HEARD + 1).expect("goes on");
        write_cut::after(Some(writes));
        let done = moved.store().begin_start(&start.plan).is_ok();
        write_cut::after(None);
        let mark = moved.store().handover_mark().expect("read").expect("a mark");
        assert_eq!(mark.floor, if writes == 0 { F } else { HEARD + 1 }, "cut after {writes}: the floor first");
        assert_eq!(moved.plain(None).is_held(), !done, "cut after {writes}");
        assert!(moved.plain(None).floor.abstains() && moved.plain(Some(F)).floor.abstains(), "cut after {writes}");
        if !done {
            moved.refused(F);
            moved.refused(HEARD);
        }
        let own_key = moved.store().start_evidence().expect("read").own_key.expect("on record");
        assert_eq!((own_key.view, own_key.counted), (HEARD, true), "cut after {writes}");

        // The same command to its end, and once more.
        for round in 0..2 {
            let (handover, start) = moved.check(HEARD + 1).expect("goes on");
            assert_eq!(start.plan.floor, FloorStart::AbstainUnder(HEARD + 1), "cut after {writes}, {round}");
            moved.store().begin_start(&start.plan).expect("written");
            store_blocks(&handover, &profile1(), &moved.new).expect("the blocks");
            let mut engine = moved.engine();
            start.plan.watch_own_key(&mut engine);
            engine.abstain_under_given_floor(HEARD + 1).expect("the floor");
            engine.take_handed_lock(&start.lock, start.domain).expect("the lock");
            assert_eq!((engine.vote_floor(), engine.locked_qc()), (&VoteFloor::Given(HEARD + 1), &moved.whole.lock));
            assert!(!engine.waits_for_handed_lock(), "the lock ends nothing");
        }
        assert_eq!(moved.store().handover_mark().expect("read").expect("a mark").step, HandoverStep::Noted);
        assert_eq!(moved.record(), VoteFloorRecord::Given { floor: HEARD + 1, barred: false });
        let plain = moved.plain(None);
        assert_eq!((plain.floor, plain.is_held()), (FloorStart::AbstainUnder(HEARD + 1), false));

        // Heard above the new floor as well: it waits above that, and the same
        // start goes on above it only.
        key_heard_in(&moved, HEARD + 20);
        assert_eq!(moved.plain(None).floor, FloorStart::AbstainUnder(HEARD + 20));
        let HandoverStartPlan::LeftOut { plan, .. } = moved.plan(HEARD + 1).expect("starts") else { panic!("the file counts") };
        assert_eq!(plan.floor, FloorStart::AbstainUnder(HEARD + 20));
        assert_eq!(moved.check(HEARD + 21).expect("goes on").1.plan.floor, FloorStart::AbstainUnder(HEARD + 21));
        if done {
            assert!(writes > 2, "the floor here twice, the note and the mark");
            break;
        }
    }
}

/// The key is heard again above the higher floor before the note is there: held
/// as before. A bar for a lost message is not lifted by a floor of the operator
/// while the key is waited for. A file that is used up starts nothing.
#[test]
fn a_held_start_that_heard_its_key_has_no_other_way_on() {
    use crate::persistence::write_cut;
    const HEARD: u64 = F + 40;
    let moved = begun();
    key_heard_in(&moved, HEARD);
    let (_, start) = moved.check(HEARD + 1).expect("goes on");
    write_cut::after(Some(1));
    moved.store().begin_start(&start.plan).expect_err("cut off");
    write_cut::after(None);
    key_heard_in(&moved, HEARD + 20);
    assert!(moved.plain(None).is_held());
    assert!(moved.refused(HEARD + 1).contains(&format!("a floor of {} or higher", HEARD + 21)));
    moved.check(HEARD + 21).expect("goes on");

    let barred = begun();
    key_heard_in(&barred, HEARD);
    barred.store().vote_log().expect("log").record_floor_barred().expect("barred");
    assert!(barred.refused(HEARD + 1).contains("lost unchecked"));

    let moved = begun();
    key_heard_in(&moved, HEARD);
    let second = moved.second("second");
    drop(second.start(F));
    assert!(moved.refused(HEARD + 1).contains(DEAD));
}

/// Without the sealed directory, or one that takes the note, nothing begins.
#[test]
fn a_sealed_directory_that_is_not_there_or_not_writable_gives_no_start() {
    let moved = Move::new();
    let away = Move { sealed: moved.sealed.with_extension("away"), whole: whole(), file: moved.file.clone(), new: moved.new.clone() };
    away.refused(F);
    let other = Move { sealed: away.whole.sealed.dir.clone(), ..away };
    assert!(other.refused(F).contains("changed"), "a directory that gave no file");

    let (_, start) = moved.check(F).expect("starts");
    std::fs::set_permissions(&moved.sealed, std::fs::Permissions::from_mode(0o500)).expect("mode");
    let err = moved.store().begin_start(&start.plan).expect_err("no note").to_string();
    std::fs::set_permissions(&moved.sealed, std::fs::Permissions::from_mode(0o700)).expect("mode");
    for part in ["handover-used", "writable from here", "hard links", &moved.sealed.display().to_string()] {
        assert!(err.contains(part), "{part:?} is not in {err:?}");
    }
    assert_eq!((moved.record(), moved.note()), (VoteFloorRecord::Given { floor: F, barred: false }, None));
    assert!(moved.plain(None).is_held());
    drop(moved.start(F));

    // The note was taken away: the directory that took the file does not go on
    // with it.
    std::fs::remove_file(moved.sealed.join("handover-used")).expect("gone");
    assert!(moved.refused(F).contains("does not say so"));
    assert_eq!(moved.plain(None).floor, FloorStart::AbstainForLock(F), "without the file it does");
}

/// The directory that n42-26 retired, with that client's names and mark.
fn retired_by_26() -> Move {
    let moved = Move::new();
    let mut handover = Handover::read(&moved.file).expect("reads");
    std::fs::remove_file(moved.sealed.join("handed-over")).expect("our mark");
    for record in &mut handover.file.records {
        let name = record.name.replace('-', "_");
        if record.sha256.is_some() && name != record.name {
            std::fs::rename(moved.sealed.join(&record.name), moved.sealed.join(&name)).expect("renamed");
        }
        record.name = name;
    }
    handover.file.client = "n42-26".to_owned();
    let json = crate::handover::format::encode(&mut handover.file).expect("encodes");
    std::fs::write(&moved.file, &json).expect("written");
    let mark = format!("N42 handed over v1 {} 1798305700 0.5.1\n", crate::handover::sha256(&json));
    std::fs::write(moved.sealed.join("handed_over"), mark).expect("their mark");
    moved
}

#[test]
fn a_directory_that_n42_26_retired_is_taken() {
    let moved = retired_by_26();
    let (_, start) = moved.check(F).expect("starts");
    drop(start);
    drop(moved.start(F));
    // The note of use is the same: no other directory takes the file.
    assert!(moved.note().is_some());
    moved.second("other").refused(F);
    drop(moved.start(F));
}

#[test]
fn a_changed_directory_of_n42_26_is_refused() {
    let named = |moved: &Move, there: bool| {
        let records = Handover::read(&moved.file).expect("reads").file.records;
        records.into_iter().find(|record| record.sha256.is_some() == there).expect("a record").name
    };
    let moved = retired_by_26();
    let (there, absent) = (named(&moved, true), named(&moved, false));
    let path = moved.sealed.join(&there);
    let raw = std::fs::read(&path).expect("a record");
    std::fs::write(&path, [&raw[..], b"x"].concat()).expect("longer");
    assert!(moved.refused(F).contains(&there));
    std::fs::remove_file(&path).expect("gone");
    assert!(moved.refused(F).contains(&there));
    std::fs::write(&path, raw).expect("as before");
    std::fs::write(moved.sealed.join(&absent), b"").expect("a file that was not there");
    assert!(moved.refused(F).contains(&absent));
    std::fs::remove_file(moved.sealed.join(&absent)).expect("as before");
    moved.check(F).expect("starts");

    // A process that has the directory in its environment, as n42-26 has it.
    let consensus = moved.sealed.clone();
    let above = tempfile::tempdir().expect("a directory");
    std::os::unix::fs::symlink(&consensus, above.path().join("consensus")).expect("a link");
    for named in [consensus.as_path(), above.path()] {
        let mut user = std::process::Command::new("sleep").arg("60").env("N42_DATA_DIR", named).spawn().expect("a process");
        let refused = moved.check(F).map(|_| ()).map_err(|err| err.to_string());
        user.kill().expect("ends");
        user.wait().expect("ended");
        assert!(refused.expect_err("in use").contains("N42_DATA_DIR"), "{}", named.display());
    }
    moved.check(F).expect("starts");

    // The mark: of another file, in another form, none.
    let mark = moved.sealed.join("handed_over");
    let line = std::fs::read_to_string(&mark).expect("the mark");
    let hash = line.split(' ').nth(4).expect("the hash").to_owned();
    for wrong in [
        line.replace(&hash, &B256::repeat_byte(9).to_string()),
        line.replace("0x", ""),
        line.replace(&hash, &hash.to_uppercase()),
        line.trim_end().to_owned(),
        line.replace("v1", "v2"),
        line.replace(" 0.5.1", ""),
        line.replace(" 0.5.1", " 0.5.1 more"),
        format!("{line}{line}"),
        String::new(),
    ] {
        std::fs::write(&mark, &wrong).expect("a mark");
        moved.refused(F);
    }
    std::fs::remove_file(&mark).expect("gone");
    assert!(moved.refused(F).contains("handed_over"));

    // A file that leaves the vote log out.
    std::fs::write(&mark, &line).expect("the mark");
    let raw = std::fs::read(&moved.file).expect("the file");
    let mut short = Handover::read(&moved.file).expect("reads").file;
    short.records.retain(|record| record.name != "vote_log.bin");
    let json = crate::handover::format::encode(&mut short).expect("encodes");
    std::fs::write(&moved.file, &json).expect("written");
    std::fs::write(&mark, line.replace(&hash, &crate::handover::sha256(&json).to_string())).expect("its mark");
    assert!(moved.refused(F).contains("vote_log.bin"));
    std::fs::write(&moved.file, raw).expect("as before");
    std::fs::remove_file(&mark).expect("gone");

    // Our own mark says nothing about a file of the other client, and a client
    // that is not known is refused.
    let json = std::fs::read(&moved.file).expect("the file");
    std::fs::write(moved.sealed.join("handed-over"), crate::handover::seal::mark_bytes(&json)).expect("our mark");
    assert!(moved.refused(F).contains("handed_over"));
    let mut other = Handover::read(&moved.file).expect("reads").file;
    other.client = "other".to_owned();
    std::fs::write(&moved.file, crate::handover::format::encode(&mut other).expect("encodes")).expect("written");
    assert!(moved.refused(F).contains("other"));
}

/// What the start leaves shows that the key has signed, whatever else is gone:
/// 0 is no floor for this directory.
#[test]
fn floor_0_is_refused_beside_what_the_start_leaves() {
    let refused = |moved: &Move, what: &str| {
        let err = moved.store().check_start_rules(Some(0), ElHead::GENESIS).expect_err(what);
        assert!(matches!(err, crate::persistence::StoreError::ZeroBesideHandover { .. }), "{what}: {err}");
    };
    // Cut off after the token.
    let moved = Move::new();
    let (_, start) = moved.check(F).expect("starts");
    crate::persistence::write_cut::after(Some(2));
    moved.store().begin_start(&start.plan).expect_err("cut off");
    crate::persistence::write_cut::after(None);
    refused(&moved, "the token alone");
    // The log and the floor files are gone, and then the token as well.
    drop(moved.start(F));
    for file in [LOG, "vote-floor.bin", "vote-abstain.bin", "consensus-checkpoint.json"] {
        let _ = std::fs::remove_file(moved.new.join(file));
    }
    refused(&moved, "the token and the blocks");
    std::fs::remove_file(moved.new.join("handover-start.bin")).expect("gone");
    let err = moved.store().check_start_rules(Some(0), ElHead::GENESIS).expect_err("the blocks alone");
    assert!(err.to_string().contains("was started with a handover file"), "{err}");
}

/// The file's commit is kept with its blocks, also where it has none, and one
/// that is damaged or missing is not taken for none.
#[test]
fn the_files_commit_is_kept() {
    let moved = Move::new();
    drop(moved.start(F));
    let commit = Handover::read(&moved.file).expect("read").verify(&profile1()).expect("verified").commit;
    assert!(commit.is_some());
    let kept = || HandedBlocks::load(&moved.new, &profile1()).commit().clone();
    assert_eq!(kept(), HandedCommit::Known(Box::new(commit.expect("a commit"))));
    let path = moved.new.join(HANDED_DIR).join("commit.json");
    std::fs::write(&path, b"null").expect("write");
    assert_eq!(kept(), HandedCommit::None);
    std::fs::write(&path, b"{").expect("write");
    assert_eq!(kept(), HandedCommit::Unreadable);
    std::fs::remove_file(&path).expect("gone");
    assert_eq!(kept(), HandedCommit::Unreadable);
}

/// A message of the member's key from above the file's views, once the note is
/// there: with a floor not above it neither the file nor its floor counts any
/// more, and the member waits above that view. A higher floor is taken. Halted
/// on such messages it is not started with the file.
#[test]
fn the_file_is_left_out_once_the_key_was_heard_elsewhere() {
    use n42_h2_consensus::{OwnKeyRecord, OwnKeyState, VoteLogWriter as _, LINE_OWN_KEY_HALT};
    let moved = Move::new();
    drop(moved.start(F));
    let heard = |state, view| {
        let record = OwnKeyRecord { state, view, counted: true, messages: Vec::new(), floor_lost: false };
        moved.store().vote_log().expect("log").record_own_key(&record).expect("written");
    };
    heard(OwnKeyState::Waits, 700);
    let before = records(&moved.new);
    for floor in [F, 700] {
        let HandoverStartPlan::LeftOut { plan, warning } = moved.plan(floor).expect("starts") else { panic!("the file counts") };
        assert_eq!(plan.floor, FloorStart::AbstainUnder(700), "{floor}");
        assert!(warning.contains("view 700") && warning.contains("Remove the flag"), "{warning}");
    }
    assert_eq!(records(&moved.new), before, "nothing was written");
    assert_eq!(moved.plain(Some(F)).floor, FloorStart::AbstainUnder(700));
    assert_eq!(moved.check(900).expect("goes on").1.plan.floor, FloorStart::AbstainUnder(900));
    for state in [OwnKeyState::SecondSigner, OwnKeyState::DoubleSigned] {
        heard(state, 710);
        let refused = moved.refused(F);
        assert!(refused.contains(LINE_OWN_KEY_HALT), "{state:?}: {refused}");
    }
}

/// A directory that never took the file and waits because its key was heard: the
/// file is left out only where the view waited for covers its floor.
#[test]
fn a_file_above_the_view_waited_for_is_not_left_out() {
    use n42_h2_consensus::{OwnKeyRecord, OwnKeyState, VoteLogWriter as _};
    for (view, left_out) in [(F - 1, false), (F, true)] {
        let moved = Move::new();
        let log = moved.store().vote_log().expect("log");
        log.record_vote(100, &QuorumCertificate::genesis()).expect("a vote");
        log.record_own_key(&OwnKeyRecord { state: OwnKeyState::Waits, view, counted: true, messages: Vec::new(), floor_lost: false }).expect("written");
        drop(log);
        if left_out {
            assert!(matches!(moved.plan(F).expect("starts"), HandoverStartPlan::LeftOut { .. }));
        } else {
            let refused = moved.refused(F);
            assert!(refused.contains("LOST") && refused.contains(&format!("above view {view}")), "{refused}");
        }
    }
}

#[path = "start_range_tests.rs"]
mod start_range_tests;

/// A halt that the new directory already holds refuses the file.
#[test]
fn a_halted_directory_takes_no_file() {
    for (name, why) in [("safety-halt.json", "a safety halt"), ("execution-halt.json", "execution layer refused")] {
        let moved = Move::new();
        moved.check(F).expect("starts before");
        std::fs::write(moved.new.join(name), b"").expect("a halt");
        let refusal = moved.refused(F);
        assert!(refusal.contains(why), "{refusal}");
    }
}
