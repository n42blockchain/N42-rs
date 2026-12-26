// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! `--consensus.first-start-head` on a consensus datadir as the import of the
//! shared bundle vector v3 leaves it.

use std::path::Path;

use alloy_primitives::hex;
use n42_h2_consensus::committed_head_marker::Marker;
use n42_h2_consensus::{ValidatorInfo, VoteLogWriter as _};
use n42_h2_primitives::bls::{BlsPublicKey, BlsSecretKey};
use n42_h2_primitives::consensus::{H2V4ChainIdentity, QuorumCertificate};
use serde_json::Value;

use super::*;
use crate::block_journal::JOURNAL_DIR;
use crate::cp1_anchor::ANCHOR_QC_FILE;
use crate::persistence::{checkpoint_from, StoreMember};

const VECTOR: &str = include_str!("../../h2-net/tests/testdata/cp1_next_block_vector_v3.json");
/// The view of the vector's `CommitQC`, on block 5.
const V: u64 = 5;

struct Bundle {
    head: FirstStartHead,
    pivot: (u64, B256),
    set: ValidatorSet,
    profile: ConsensusSigningProfile,
    commit_qc: Vec<u8>,
    next_block: Vec<u8>,
}

fn text(value: &Value) -> &str {
    value.as_str().expect("a string")
}

fn bundle() -> Bundle {
    let v: Value = serde_json::from_str(VECTOR).expect("json");
    let bytes = |name: &str| hex::decode(text(&v["bundle_files_hex"][name])).expect("hex");
    let hash = |value: &Value| text(value).parse::<B256>().expect("a hash");
    let validators: Vec<ValidatorInfo> = v["genesis"]["config"]["hotstuff"]["validators"]
        .as_array()
        .expect("validators")
        .iter()
        .map(|one| ValidatorInfo {
            address: text(&one["address"]).parse().expect("an address"),
            bls_public_key: BlsPublicKey::from_bytes(
                &hex::decode(text(&one["blsKey"])).expect("hex").try_into().expect("48 bytes"),
            )
            .expect("a key"),
            p2p_peer_id: None,
        })
        .collect();
    let pivot = v["pivot_number"].as_u64().expect("a number");
    Bundle {
        head: FirstStartHead { number: pivot + 1, hash: hash(&v["block_hash"]) },
        pivot: (pivot, hash(&v["header_p_hash"])),
        set: ValidatorSet::new(&validators, 1),
        profile: ConsensusSigningProfile::H2V4(H2V4ChainIdentity { chain_id: 1144, genesis_hash: hash(&v["genesis_hash"]) }),
        commit_qc: bytes("commit-qc.bin"),
        next_block: bytes("next-block.rlp"),
    }
}

impl Bundle {
    /// What the import writes into a consensus datadir.
    fn import(&self, dir: &Path) {
        std::fs::write(dir.join(NEXT_BLOCK_FILE), &self.next_block).expect("the block");
        std::fs::write(dir.join(ANCHOR_QC_FILE), &self.commit_qc).expect("the anchor");
        let marker = Marker { hash: self.head.hash, height: Some(self.head.number), qc: vec![1] };
        committed_head_marker::write(&committed_head_marker::marker_path(dir), &marker).expect("the marker");
    }

    fn start(&self, floor: u64) -> FirstStart<'_> {
        FirstStart {
            head: self.head,
            floor: Some(floor),
            el_head: self.pivot,
            el: ElHead { number: self.pivot.0, view: Some(4) },
            set: &self.set,
            profile: self.profile,
        }
    }
}

fn member() -> BlsSecretKey {
    BlsSecretKey::key_gen(&[7; 32]).expect("key")
}

fn store(dir: &Path) -> ConsensusStore {
    store_on(dir, true)
}

fn store_on(dir: &Path, profile1: bool) -> ConsensusStore {
    let member = StoreMember { key: member().public_key(), tenure: 1, rotate_from: None, epoch_length: 0, profile1, only_validator: false };
    ConsensusStore::open(dir).expect("open").for_member(member)
}

/// The files of `dir` with their bytes, but for `consensus.lock`: opening the
/// store makes it.
fn listing(dir: &Path) -> Vec<(std::path::PathBuf, Vec<u8>)> {
    let mut out: Vec<_> = std::fs::read_dir(dir)
        .expect("read")
        .map(|entry| entry.expect("an entry").path())
        .filter(|path| path.is_file() && *path != dir.join("consensus.lock"))
        .map(|path| (path.clone(), std::fs::read(&path).expect("bytes")))
        .collect();
    out.sort();
    out
}

/// Refused with `why`, and nothing in `dir` changed.
#[track_caller]
fn refused(dir: &Path, start: &FirstStart<'_>, why: &str) {
    let before = listing(dir);
    let err = store(dir).check_first_start(start).expect_err("refused").to_string();
    if err.starts_with("--consensus.first-start-head refused") {
        assert!(err.contains("is given once for each key") && err.contains("--consensus.vote-floor alone"), "{err}");
    }
    assert!(err.contains(why), "{why:?} is not in {err:?}");
    assert_eq!(listing(dir), before, "{why}: nothing was written");
}

fn imported(bundle: &Bundle) -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("a dir");
    bundle.import(dir.path());
    dir
}

/// The start with the flag ignored: what it does about the floor, and the
/// command's floor where that is left out.
#[track_caller]
fn ignored(dir: &Path, start: &FirstStart<'_>) -> (FloorStart, Option<u64>) {
    let before = listing(dir);
    let first = store(dir).check_first_start(start).expect("started");
    assert_eq!(listing(dir), before, "checked only");
    match first {
        FirstStartPlan::Ignored(plan) => (plan.floor, plan.left_out),
        counts @ FirstStartPlan::Counts(_) => panic!("{counts:?}"),
    }
}

/// Counts once: the member then signs above its floor, over plain restarts too.
/// The same command starts it again as the member it is.
#[test]
fn the_first_start_puts_the_floor_in_force_once() {
    let bundle = bundle();
    let dir = imported(&bundle);
    let plan = store(dir.path()).check_first_start(&bundle.start(20)).expect("taken");
    assert!(matches!(&plan, FirstStartPlan::Counts(plan) if plan.floor == FloorStart::Floor(20)));
    assert!(plan.needs_the_bundle());
    store(dir.path()).begin_start(plan.plan()).expect("written");
    assert_eq!(store(dir.path()).vote_floor().expect("record"), VoteFloorRecord::Set(20));
    assert_eq!(ignored(dir.path(), &bundle.start(20)), (FloorStart::Floor(20), None));
    let again = store(dir.path()).check_first_start(&bundle.start(20)).expect("started");
    assert!(again.needs_the_bundle(), "cut off before the anchor was taken");
    let el = ElHead { number: 4, view: Some(4) };
    assert_eq!(store(dir.path()).check_start_rules(None, el).expect("a plain start").floor, FloorStart::Floor(20));
}

/// Without the flag the same floor in the same directory leaves it abstaining,
/// and the flag does not end that later.
#[test]
fn without_the_flag_the_member_abstains() {
    let bundle = bundle();
    let dir = imported(&bundle);
    let el = ElHead { number: 4, view: Some(4) };
    assert_eq!(store(dir.path()).floor_start(Some(20), el).expect("given"), FloorStart::AbstainUnder(20));
    assert_eq!(ignored(dir.path(), &bundle.start(20)), (FloorStart::AbstainUnder(20), None));
}

/// The only validator of a chain is not left waiting beside a bundle either.
#[test]
fn the_only_validator_does_not_wait_with_the_flag() {
    let bundle = bundle();
    let dir = imported(&bundle);
    store(dir.path()).floor_start(None, ElHead::GENESIS).expect("abstains");
    let start = bundle.start(0);
    let of = |only_validator| {
        let member = StoreMember { key: member().public_key(), tenure: 1, rotate_from: None, epoch_length: 0, profile1: true, only_validator };
        ConsensusStore::open(dir.path()).expect("open").for_member(member).check_first_start(&FirstStart { floor: None, ..start })
    };
    assert!(matches!(of(false), Ok(FirstStartPlan::Ignored(plan)) if plan.floor == FloorStart::Abstain));
    let before = listing(dir.path());
    let err = of(true).expect_err("refused").to_string();
    assert!(err.contains("the only validator"), "{err}");
    assert_eq!(listing(dir.path()), before);
}

/// A start that is cut off before the floor is written may be given again; from
/// then on the member votes above the floor without the flag.
#[test]
fn a_first_start_cut_off_anywhere_counts_at_most_once() {
    use crate::persistence::write_cut;
    let bundle = bundle();
    for cuts in 0..4 {
        let dir = imported(&bundle);
        let held = store(dir.path());
        let plan = held.check_first_start(&bundle.start(20)).expect("taken");
        write_cut::after(Some(cuts));
        assert!(held.begin_start(plan.plan()).is_err(), "cut after {cuts}: the first write, the log, the floor file, the mark");
        write_cut::after(None);
        drop(held);
        assert_eq!(crate::persistence::an_earlier_build_refuses(dir.path()), cuts > 0, "cut after {cuts}");
        let again = store(dir.path()).check_first_start(&bundle.start(20)).expect("the same command");
        assert_eq!(matches!(again, FirstStartPlan::Counts(_)), cuts < 3, "cut after {cuts}");
        assert_eq!(again.plan().floor, FloorStart::Floor(20), "cut after {cuts}");
        let plain = store(dir.path()).check_start_rules(None, ElHead { number: 4, view: Some(4) }).expect("starts").floor;
        assert_eq!(plain, if cuts < 3 { FloorStart::Abstain } else { FloorStart::Floor(20) }, "cut after {cuts}");
    }
}

/// A member that has gone on: the flag is ignored whatever it says, and the
/// record binds. The command's floor counts where it is not behind the record.
#[test]
fn a_member_that_signed_or_ended_an_abstention_ignores_the_flag() {
    let bundle = bundle();
    let vote = |dir: &Path, view| store(dir).vote_log().expect("log").record_vote(view, &QuorumCertificate::genesis()).expect("a vote");
    // The first start, and votes above its floor.
    let dir = imported(&bundle);
    let plan = store(dir.path()).check_first_start(&bundle.start(20)).expect("taken");
    store(dir.path()).begin_start(plan.plan()).expect("written");
    vote(dir.path(), 25);
    let start = bundle.start(20);
    assert_eq!(ignored(dir.path(), &start), (FloorStart::Floor(20), Some(20)));
    assert!(!store(dir.path()).check_first_start(&start).expect("started").needs_the_bundle());
    assert_eq!(ignored(dir.path(), &FirstStart { floor: None, ..start }), (FloorStart::Floor(20), None));
    assert_eq!(ignored(dir.path(), &bundle.start(30)), (FloorStart::Floor(30), None), "a higher floor holds");
    let other = FirstStartHead { number: 9, hash: B256::repeat_byte(3) };
    assert_eq!(ignored(dir.path(), &FirstStart { head: other, ..start }), (FloorStart::Floor(20), Some(20)));

    // A signature of its own and no floor.
    let dir = imported(&bundle);
    vote(dir.path(), 6);
    assert_eq!(ignored(dir.path(), &start), (FloorStart::Floor(20), None));
    assert_eq!(ignored(dir.path(), &FirstStart { floor: None, ..start }), (FloorStart::None, None));

    // An abstention that has ended.
    let dir = imported(&bundle);
    store(dir.path()).floor_start(Some(20), start.el).expect("given");
    assert_eq!(ignored(dir.path(), &start), (FloorStart::AbstainUnder(20), None));
    store(dir.path()).vote_log().expect("log").record_vote_floor(21).expect("ended");
    vote(dir.path(), 22);
    assert_eq!(ignored(dir.path(), &start), (FloorStart::Floor(21), Some(20)));
}

/// The same command after the record was deleted, whole or in part.
#[test]
fn a_member_that_lost_its_record_is_refused() {
    let bundle = bundle();
    let floor = ["vote-floor.bin", "vote-abstain.bin"];
    for (what, files) in [
        ("the log", &["vote-log.bin"][..]),
        ("the log and a floor file", &["vote-log.bin", floor[0]]),
        ("the floor", &floor),
        ("all", &["vote-log.bin", floor[0], floor[1]]),
    ] {
        let dir = imported(&bundle);
        let plan = store(dir.path()).check_first_start(&bundle.start(20)).expect("taken");
        store(dir.path()).begin_start(plan.plan()).expect("written");
        store(dir.path()).vote_log().expect("log").record_view(21).expect("a view");
        let mut journal = BlockJournal::open(dir.path().join(JOURNAL_DIR)).expect("journal");
        journal.append(5, bundle.head.hash, bundle.pivot.1, &bundle.next_block).expect("append");
        drop(journal);
        assert!(matches!(ignored(dir.path(), &bundle.start(20)), (FloorStart::Floor(20), _)), "{what}");
        for file in files {
            std::fs::remove_file(dir.path().join(file)).expect("deleted");
        }
        refused(dir.path(), &bundle.start(20), "refused");
    }
}

/// A member that waits because its key was heard elsewhere is no new one, also
/// where its log and floor are gone: the flag is ignored and the member abstains.
#[test]
fn the_flag_is_ignored_beside_a_message_of_the_own_key() {
    use n42_h2_consensus::{OwnKeyRecord, OwnKeyState};
    let bundle = bundle();
    let dir = imported(&bundle);
    let plan = store(dir.path()).check_first_start(&bundle.start(20)).expect("taken");
    store(dir.path()).begin_start(plan.plan()).expect("written");
    let heard = OwnKeyRecord { state: OwnKeyState::Waits, view: 40, counted: true, messages: Vec::new(), floor_lost: false };
    store(dir.path()).vote_log().expect("log").record_own_key(&heard).expect("written");
    for file in ["vote-log.bin", "vote-floor.bin", "vote-abstain.bin"] {
        std::fs::remove_file(dir.path().join(file)).expect("deleted");
    }
    let start = FirstStart { floor: None, ..bundle.start(20) };
    assert!(ignored(dir.path(), &start).0.abstains());
}

/// Where the flag would be ignored a halt still refuses the start.
#[test]
fn a_halt_refuses_the_start_of_a_member_that_has_begun() {
    let bundle = bundle();
    for (file, why) in [
        ("safety-halt.json", "a safety halt"),
        ("safety-halt.json.tmp", "a safety halt"),
        ("fork-evidence.json", "a safety halt"),
        ("fork-evidence.json.tmp", "a safety halt"),
        ("execution-halt.json", "execution layer refused"),
        ("refused-commit.json", "execution layer refused"),
    ] {
        let dir = imported(&bundle);
        let plan = store(dir.path()).check_first_start(&bundle.start(20)).expect("taken");
        store(dir.path()).begin_start(plan.plan()).expect("written");
        ignored(dir.path(), &bundle.start(20));
        std::fs::write(dir.path().join(file), b"").expect("a halt");
        refused(dir.path(), &bundle.start(20), why);
    }
}

/// The directory is not the import's own any more, and no member's that votes.
#[test]
fn a_directory_with_an_earlier_life_is_refused() {
    let bundle = bundle();
    let start = bundle.start(20);
    type Life<'a> = (&'a str, &'a dyn Fn(&Path), &'a str);
    let lives: [Life<'_>; 14] = [
        ("moved", &|dir| store(dir).vote_log().expect("log").record_view(6).expect("a view"), "with records"),
        ("a cut log", &|dir| std::fs::write(dir.join("vote-log.bin"), b"").expect("cut"), "cut to 0 bytes"),
        ("a loss", &|dir| {
            store(dir).floor_start(None, ElHead::GENESIS).expect("abstains");
            std::fs::remove_file(dir.join("vote-log.bin")).expect("lost");
            store(dir).floor_start(None, ElHead::GENESIS).expect("abstains");
        }, "an abstention"),
        ("a request", &|dir| store(dir).begin_vote_floor_request(Some(20)).expect("written"), "asked for a vote floor"),
        ("a checkpoint", &|dir| {
            let (tx, _rx) = tokio::sync::mpsc::channel(4);
            let engine = n42_h2_consensus::ConsensusEngine::new(0, member(), bundle.set.clone(), 1_000, 4_000, tx);
            store(dir).save(&checkpoint_from(&engine)).expect("saved");
        }, "the checkpoint"),
        ("a journalled block", &|dir| {
            let mut journal = BlockJournal::open(dir.join(JOURNAL_DIR)).expect("journal");
            journal.append(5, bundle.head.hash, bundle.pivot.1, &bundle.next_block).expect("append");
        }, "the block journal"),
        ("a later commit", &|dir| {
            let marker = Marker { hash: B256::repeat_byte(9), height: Some(9), qc: vec![1] };
            committed_head_marker::write(&committed_head_marker::marker_path(dir), &marker).expect("marker");
        }, "the committed-head marker"),
        ("a handover", &|dir| std::fs::write(dir.join("handover-start.bin"), b"").expect("mark"), "handover"),
        ("a handover's mark", &|dir| {
            let step = crate::persistence::HandoverStep::Begun;
            let mark = crate::persistence::HandoverMark { file: B256::ZERO, token: B256::ZERO, floor: 9, signed_up_to: 5, step, ended_under: None };
            crate::persistence::write_handover_mark(dir, mark).expect("mark");
        }, "was started with a handover file"),
        ("the directory of n42-26", &|dir| std::fs::write(dir.join("vote_log.bin"), b"").expect("record"), "an n42-26 member"),
        ("handed over by n42-26", &|dir| std::fs::write(dir.join("handed_over"), b"").expect("mark"), "a handover file was written from this directory"),
        ("handed over", &|dir| std::fs::write(dir.join("handed-over"), b"").expect("mark"), "a handover file was written from this directory"),
        ("a halt", &|dir| std::fs::write(crate::safety_halt::evidence_path(dir), b"{}").expect("halt"), "a safety halt"),
        ("a halt's record alone", &|dir| std::fs::write(dir.join("fork-evidence.json"), b"").expect("record"), "a safety halt"),
    ];
    for (what, live, why) in lives {
        let dir = imported(&bundle);
        store(dir.path()).check_first_start(&start).unwrap_or_else(|err| panic!("{what}: before: {err}"));
        live(dir.path());
        refused(dir.path(), &start, why);
    }
}

/// Another head, no floor or one too low, and another chain.
#[test]
fn a_start_that_is_not_the_bundle_s_is_refused() {
    let bundle = bundle();
    let dir = imported(&bundle);
    let start = bundle.start(20);
    let other = B256::repeat_byte(3);
    refused(dir.path(), &FirstStart { floor: None, ..start }, "needs --consensus.vote-floor");
    refused(dir.path(), &FirstStart { head: FirstStartHead { number: 6, ..start.head }, ..start }, "the bundle's head is 5:");
    refused(dir.path(), &FirstStart { head: FirstStartHead { hash: other, ..start.head }, ..start }, "the bundle's head is 5:");
    refused(dir.path(), &FirstStart { el_head: (4, other), ..start }, "is not the parent");
    refused(dir.path(), &FirstStart { el_head: (5, bundle.head.hash), ..start }, "not the one of the execution layer's head");
    // A tenure of 1: a timeout of view 5 leads to view 6.
    for floor in [0, V] {
        refused(dir.path(), &bundle.start(floor), "is below 6");
    }
    store(dir.path()).check_first_start(&bundle.start(V + 1)).expect("taken");
    let elsewhere = H2V4ChainIdentity { chain_id: 1145, genesis_hash: B256::ZERO };
    refused(dir.path(), &FirstStart { profile: ConsensusSigningProfile::H2V4(elsewhere), ..start }, "does not verify");
    let infos: Vec<_> = (0..4u8)
        .map(|i| ValidatorInfo {
            address: alloy_primitives::Address::with_last_byte(i),
            bls_public_key: BlsSecretKey::key_gen(&[i + 1; 32]).expect("key").public_key(),
            p2p_peer_id: None,
        })
        .collect();
    let set = ValidatorSet::new(&infos, 1);
    refused(dir.path(), &FirstStart { set: &set, ..start }, "does not verify");

    let err = store_on(dir.path(), false).check_first_start(&start).expect_err("refused").to_string();
    assert!(err.contains("profile 1"), "{err}");
}

/// What the import wrote is not whole.
#[test]
fn an_import_without_a_part_is_refused() {
    let bundle = bundle();
    let start = bundle.start(20);
    for (file, why) in [
        (NEXT_BLOCK_FILE, "without the body of block 5"),
        (ANCHOR_QC_FILE, "the committed-head marker"),
        (committed_head_marker::MARKER_FILE, "is not the one the bundle's import writes"),
    ] {
        let dir = imported(&bundle);
        std::fs::remove_file(dir.path().join(file)).expect("removed");
        refused(dir.path(), &start, why);
    }
    // No bundle at all: a new directory.
    let dir = tempfile::tempdir().expect("a dir");
    refused(dir.path(), &start, "no bundle was imported");
    // A body with a byte turned.
    let dir = imported(&bundle);
    let mut turned = bundle.next_block.clone();
    *turned.last_mut().expect("bytes") ^= 1;
    std::fs::write(dir.path().join(NEXT_BLOCK_FILE), turned).expect("written");
    refused(dir.path(), &start, NEXT_BLOCK_FILE);
}

/// The block goes into the journal once, and not where this member's own seal
/// on it would make the vote log look like an older one.
#[test]
fn the_bundle_s_block_goes_into_the_journal() {
    let bundle = bundle();
    let dir = imported(&bundle);
    let other = member().public_key();
    let open = || BlockJournal::open(dir.path().join(JOURNAL_DIR)).expect("journal");
    let hash = bundle.head.hash;
    for _ in 0..2 {
        let mut journal = open();
        let held = journal_next_block(dir.path(), hash, 0, &other, &mut journal).expect("fits");
        assert_eq!((held, journal.len()), (Some((5, hash)), 1));
    }
    assert_eq!(open().entries().expect("entries")[0].body[..], bundle.next_block[..], "byte for byte");
    assert!(journal_next_block(dir.path(), B256::repeat_byte(3), 0, &other, &mut open()).is_err(), "another anchor's");

    let block = n42_h2_consensus::check_next_block(&bundle.next_block, hash, true).expect("the block");
    let sealer = (0..4)
        .map(|i| bundle.set.get_public_key(i).expect("a member").clone())
        .find(|key| n42_h2_consensus::verify_seal(&block.header, key).is_ok())
        .expect("a sealer");
    for (floor, held) in [(0, false), (V, true)] {
        let dir = imported(&bundle);
        let mut journal = BlockJournal::open(dir.path().join(JOURNAL_DIR)).expect("journal");
        let got = journal_next_block(dir.path(), hash, floor, &sealer, &mut journal).expect("fits");
        assert_eq!((got.is_some(), journal.len()), (held, usize::from(held)), "floor {floor}");
    }
    std::fs::remove_file(dir.path().join(NEXT_BLOCK_FILE)).expect("removed");
    assert_eq!(journal_next_block(dir.path(), hash, 0, &other, &mut open()).expect("an ordinary join"), None);
}

#[test]
fn the_head_is_read_as_number_and_hash() {
    let head = FirstStartHead { number: 7, hash: B256::repeat_byte(0xab) };
    assert_eq!(head.to_string().parse(), Ok(head));
    for bad in ["", "7", "x:0x00", "7:0x12", ":"] {
        assert!(bad.parse::<FirstStartHead>().is_err(), "{bad:?}");
    }
}

/// A record that says that the member abstains: the flag ends nothing, with and
/// without a floor beside it. A lost one is refused.
#[test]
fn an_abstaining_member_ignores_the_flag_and_abstains_on() {
    let bundle = bundle();
    let el = ElHead { number: 4, view: Some(4) };
    let bare = FirstStart { floor: None, ..bundle.start(0) };
    for (given, plain, with) in [
        (None, FloorStart::Abstain, FloorStart::AbstainUnder(500)),
        (Some(20), FloorStart::AbstainUnder(20), FloorStart::AbstainUnder(500)),
    ] {
        let dir = imported(&bundle);
        store(dir.path()).floor_start(given, el).expect("abstains");
        for views in [None, Some(100)] {
            if let Some(view) = views {
                store(dir.path()).vote_log().expect("log").record_view(view).expect("a view");
            }
            assert_eq!(ignored(dir.path(), &bare), (plain, None), "{given:?}, {views:?}");
            assert_eq!(ignored(dir.path(), &bundle.start(500)), (with, None), "{given:?}, {views:?}");
            let first = store(dir.path()).check_first_start(&bare).expect("started");
            assert!(!first.needs_the_bundle());
            assert!(first.warning(None).expect("a warning").contains("this member abstains"));
        }
        std::fs::remove_file(dir.path().join("vote-log.bin")).expect("lost");
        refused(dir.path(), &bundle.start(500), "a record that is lost");
    }
}

/// A record of view 100 and a floor of 500 beside the flag: the start is the one
/// without the flag, over every stop, and the warning names both views.
#[test]
fn a_floor_above_the_record_binds_beside_the_ignored_flag() {
    use crate::persistence::write_cut;
    let bundle = bundle();
    let el = ElHead { number: 4, view: Some(4) };
    for cuts in 0..5 {
        let dir = imported(&bundle);
        store(dir.path()).vote_log().expect("log").record_timeout(100, &QuorumCertificate::genesis()).expect("a timeout");
        assert_eq!(ignored(dir.path(), &bundle.start(99)), (FloorStart::None, Some(99)), "passed");
        let start = bundle.start(500);
        assert_eq!(ignored(dir.path(), &start), (FloorStart::Floor(500), None));
        assert_eq!(store(dir.path()).check_start_rules(Some(500), el).expect("starts").floor, FloorStart::Floor(500));
        let first = store(dir.path()).check_first_start(&start).expect("started");
        let warning = first.warning(Some(500)).expect("a warning");
        for part in ["signed on this record: 100;", "vote floor given: 500.", "stop this member", "LOST", "A key gets it once"] {
            assert!(warning.contains(part), "{part:?} is not in {warning:?}");
        }
        write_cut::after(Some(cuts));
        let _ = store(dir.path()).begin_start(first.plan());
        write_cut::after(None);
        assert_eq!(ignored(dir.path(), &start).0, FloorStart::Floor(500), "cut after {cuts}");
        // Without the floor, a start cut off before it was recorded is refused.
        match store(dir.path()).check_start_rules(None, el) {
            Ok(plan) => assert!(!plan.floor.abstains(), "cut after {cuts}"),
            Err(err) => assert!(matches!(err, StoreError::VoteFloorRequestRefused { requested: 500, .. }), "cut after {cuts}: {err}"),
        }
    }
}

/// A member whose key was heard elsewhere: the flag left in the command is
/// ignored, and the member waits above that view. A halt refuses the start, also
/// where its file is all there is.
#[test]
fn the_flag_does_not_count_once_the_key_was_heard_elsewhere() {
    use n42_h2_consensus::{OwnKeyRecord, OwnKeyState, LINE_OWN_KEY_HALT};
    let bundle = bundle();
    let record = |state, view| OwnKeyRecord { state, view, counted: true, messages: Vec::new(), floor_lost: false };
    let dir = imported(&bundle);
    let plan = store(dir.path()).check_first_start(&bundle.start(20)).expect("taken");
    store(dir.path()).begin_start(plan.plan()).expect("written");
    let hears = |state, view| store(dir.path()).vote_log().expect("log").record_own_key(&record(state, view)).expect("written");
    hears(OwnKeyState::Waits, 40);
    assert_eq!(ignored(dir.path(), &bundle.start(20)), (FloorStart::AbstainUnder(40), None));
    for state in [OwnKeyState::SecondSigner, OwnKeyState::DoubleSigned] {
        hears(state, 50);
        refused(dir.path(), &bundle.start(20), LINE_OWN_KEY_HALT);
    }
    let new = imported(&bundle);
    let raw = serde_json::to_vec(&record(OwnKeyState::SecondSigner, 50)).expect("json");
    std::fs::write(new.path().join("own-key-halt.json"), raw).expect("a halt");
    refused(new.path(), &bundle.start(20), LINE_OWN_KEY_HALT);
}
