// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The start of a member with a store, step by step, for `h2_validator` and
//! the fleet tests alike. The order is what a stop in between relies on:
//!
//! 1. [`MemberStart::check`]: everything is read and nothing is written, so a
//!    start that is refused leaves the directory as it was. The execution
//!    layer's head counts, so it has to be known.
//! 2. [`MemberStart::begin`]: the last commit on record is checked, then the
//!    floor or its absence is written, then a handover file's blocks. The vote
//!    log that comes back is in place before the first signature.
//! 3. [`engine`], from what was on record before step 2.
//! 4. [`MemberStart::set_floor`]: before the engine can sign.
//! 5. The caller restores the entry certificates and the start head, and takes
//!    the bundle's anchor (`settlement_start::decide_start`).
//! 6. [`MemberStart::take_lock`]: after the anchor, whose certificate may be the
//!    higher one.

use std::path::Path;
use std::sync::Arc;

use n42_h2_consensus::protocol::quorum::ConsensusSigningProfile;
use n42_h2_consensus::{ConsensusEngine, ConsensusError, EngineOutput, EpochManager, ValidatorSet, VoteLogWriter};
use n42_h2_primitives::bls::BlsSecretKey;
use n42_h2_primitives::consensus::QuorumCertificate;
use tokio::sync::mpsc;

use crate::first_start::{FirstStart, FirstStartError};
use crate::handover::start::{store_blocks, HandoverStart, HandoverStartPlan};
use crate::handover::{Handover, HandoverError, Member};
use crate::persistence::{check_restored_commit, ConsensusCheckpoint, ConsensusStore, FileVoteLog, FloorStart, StartPlan, StoreError};
use crate::start_rules::ElHead;

/// What the command asks for.
#[derive(Debug)]
pub enum StartAs<'a> {
    /// An observer: it signs nothing.
    Observer,
    /// A validator, with `--consensus.vote-floor` or without.
    Plain(Option<u64>),
    /// With `--consensus.first-start-head`.
    AllNew(FirstStart<'a>),
    /// With `--consensus.handover`.
    Handover {
        /// Who the member is.
        member: &'a Member,
        /// The handover file.
        file: &'a Path,
        /// The directory that gave it.
        sealed: &'a Path,
        /// `--consensus.vote-floor`.
        floor: u64,
        /// `--consensus.handover-qc`.
        replacement: Option<&'a [u8]>,
    },
}

/// Why a member does not start.
#[derive(Debug, thiserror::Error)]
pub enum MemberStartError {
    /// By its own record, or the floor given.
    #[error("vote floor: {0}")]
    Store(#[from] StoreError),
    /// By the handover file.
    #[error("handover: {0}")]
    Handover(#[from] HandoverError),
    /// By the conditions of a first start from a bundle's block.
    #[error("first start: {0}")]
    FirstStart(#[from] FirstStartError),
    /// The last commit on record does not verify: corrupt local state.
    #[error("the last committed QC of view {view} on record does not verify: {reason}")]
    CorruptCommit {
        /// Its view.
        view: u64,
        /// Why.
        reason: String,
    },
    /// Such a first start without the bundle's anchor.
    #[error("first start: the bundle's anchor was not taken; nothing was signed, and this member does not run without it")]
    NoAnchor,
    /// The engine did not take the floor or the lock.
    #[error(transparent)]
    Engine(#[from] ConsensusError),
}

/// A start that was not refused.
#[derive(Debug)]
pub struct MemberStart {
    plan: StartPlan,
    observer: bool,
    handed: Option<Box<(Handover, HandoverStart)>>,
    needs_the_bundle: bool,
    counts_as_first: bool,
    warnings: Vec<String>,
}

/// What [`MemberStart::begin`] gives.
#[derive(Debug)]
pub struct Begun {
    /// What was on record before.
    pub loaded: Option<ConsensusCheckpoint>,
    /// The locks that were on record before, for `H2Service::with_recorded_locks`.
    pub recorded_locks: Vec<QuorumCertificate>,
    /// The vote log.
    pub vote_log: FileVoteLog,
    /// How many blocks a handover file brought.
    pub handed_blocks: usize,
}

impl MemberStart {
    /// Decides on the start of the member in `store`. Reads only, but for a
    /// halt on messages of the own key that was not written whole.
    pub fn check(store: &ConsensusStore, how: StartAs<'_>, el: ElHead) -> Result<Self, MemberStartError> {
        let plain = |plan| Self {
            plan,
            observer: false,
            handed: None,
            needs_the_bundle: false,
            counts_as_first: false,
            warnings: Vec::new(),
        };
        let mut start = match how {
            StartAs::Observer => Self { observer: true, ..plain(store.observer_start()?) },
            StartAs::Plain(floor) => plain(store.check_plain_start(floor, el)?),
            StartAs::AllNew(first) => {
                let checked = store.check_first_start(&first)?;
                let warning = checked.warning(first.floor);
                Self {
                    needs_the_bundle: checked.needs_the_bundle(),
                    counts_as_first: warning.is_none(),
                    warnings: warning.into_iter().collect(),
                    ..plain(checked.plan().clone())
                }
            }
            StartAs::Handover { member, file, sealed, floor, replacement } => {
                match store.check_handover_start(member, file, sealed, floor, replacement, el)? {
                    HandoverStartPlan::Counts(taken) => {
                        let plan = taken.1.plan.clone();
                        Self { handed: Some(taken), ..plain(plan) }
                    }
                    HandoverStartPlan::LeftOut { plan, warning } => Self { warnings: vec![warning], ..plain(*plan) },
                }
            }
        };
        let plan = &start.plan;
        let more = [plan.held_warning(), plan.floor_warning(), plan.far_floor_warning(), plan.evidence.behind(plan.el)];
        start.warnings.extend(more.into_iter().flatten());
        Ok(start)
    }

    /// The plan.
    pub const fn plan(&self) -> &StartPlan {
        &self.plan
    }

    /// The handover file this start takes, with what was checked of it.
    pub fn handed(&self) -> Option<&(Handover, HandoverStart)> {
        self.handed.as_deref()
    }

    /// Whether the member does not run without the bundle's anchor and block.
    pub const fn needs_the_bundle(&self) -> bool {
        self.needs_the_bundle
    }

    /// Whether this is the first start of a member among members that all start
    /// new: the flag for it counted.
    pub const fn counts_as_first(&self) -> bool {
        self.counts_as_first
    }

    /// What to tell the operator.
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }

    /// Writes what was decided. Nothing is written when the last commit on
    /// record does not verify against `set`.
    pub fn begin(
        &self,
        store: &ConsensusStore,
        set: &ValidatorSet,
        profile: ConsensusSigningProfile,
        member: &Member,
    ) -> Result<Begun, MemberStartError> {
        let (loaded, recorded_locks) = on_record(store, set, profile)?;
        store.begin_start(&self.plan)?;
        let handed_blocks = match &self.handed {
            Some(taken) => store_blocks(&taken.0, member, store.dir())?,
            None => 0,
        };
        Ok(Begun { loaded, recorded_locks, vote_log: store.vote_log()?, handed_blocks })
    }

    /// Puts the floor of a member with a store in force, or its absence, and has
    /// a validator look at messages of its own key. A halted member is halted
    /// here, before it can sign.
    pub fn set_floor(&self, engine: &mut ConsensusEngine) -> Result<(), MemberStartError> {
        engine.note_disk_view(self.plan.least_floor());
        if self.plan.halt(engine) {
            return Ok(());
        }
        if !self.observer {
            self.plan.watch_own_key(engine);
        }
        if self.plan.is_held() {
            engine.hold_abstention();
        }
        match self.plan.floor {
            // The range is no place to sign in for a member with a whole record either.
            FloorStart::None if !self.observer && engine.void_gate().is_some() => engine.set_vote_floor(0)?,
            FloorStart::None => {}
            FloorStart::Floor(floor) => engine.set_vote_floor(floor)?,
            floor if self.observer && floor.abstains() => engine.abstain_without_floor(),
            FloorStart::Abstain | FloorStart::AbstainAfterLoss(_) => engine.abstain_without_floor(),
            FloorStart::AbstainUnder(floor) => engine.abstain_under_given_floor(floor)?,
            FloorStart::AbstainForLock(floor) => engine.wait_for_handed_lock(floor)?,
        }
        Ok(())
    }

    /// Takes the lock of the handover file, if there is one. `anchored`: the
    /// bundle's anchor was taken.
    pub fn take_lock(&self, engine: &mut ConsensusEngine, anchored: bool) -> Result<(), MemberStartError> {
        if self.needs_the_bundle && !anchored {
            return Err(MemberStartError::NoAnchor);
        }
        if let Some((_, handed)) = self.handed() {
            engine.take_handed_lock(&handed.lock, handed.domain)?;
        }
        Ok(())
    }
}

/// What an engine is made of beside the record.
#[derive(Debug)]
pub struct EngineParts {
    /// The member's index.
    pub index: u32,
    /// Its key.
    pub key: BlsSecretKey,
    /// The validator set.
    pub set: ValidatorSet,
    /// The base timeout.
    pub base_timeout_ms: u64,
    /// The longest timeout.
    pub max_timeout_ms: u64,
    /// Where its output goes.
    pub output: mpsc::Sender<EngineOutput>,
}

/// What is on record: the checkpoint and the locks. An error where the last commit
/// does not verify against `set`. Reads only.
pub(crate) fn on_record(
    store: &ConsensusStore,
    set: &ValidatorSet,
    profile: ConsensusSigningProfile,
) -> Result<(Option<ConsensusCheckpoint>, Vec<QuorumCertificate>), MemberStartError> {
    let loaded = store.load()?;
    if let Some(held) = &loaded {
        check_restored_commit(held, set, profile)
            .map_err(|reason| MemberStartError::CorruptCommit { view: held.last_committed_qc.view, reason })?;
    }
    Ok((loaded, store.recorded_locks()?))
}

/// The engine of a member with a store, resumed from `loaded` if there is a
/// record, writing to `log`.
pub fn engine(parts: EngineParts, loaded: Option<ConsensusCheckpoint>, log: Arc<dyn VoteLogWriter>) -> ConsensusEngine {
    let EngineParts { index, key, set, base_timeout_ms, max_timeout_ms, output } = parts;
    let epochs = EpochManager::new(set);
    match loaded {
        None => ConsensusEngine::with_epoch_manager_and_vote_log(index, key, epochs, base_timeout_ms, max_timeout_ms, output, log),
        Some(held) => ConsensusEngine::with_recovered_state_and_vote_log(
            index,
            key,
            epochs,
            base_timeout_ms,
            max_timeout_ms,
            output,
            held.view,
            held.locked_qc,
            held.last_committed_qc,
            held.consecutive_timeouts,
            held.last_voted_view,
            held.last_commit_voted_view,
            log,
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::persistence::VoteFloorRecord;
    use n42_h2_consensus::{ConsensusEvent, OwnKeyRecord, OwnKeyState, ValidatorInfo, VoteFloor};
    use n42_h2_primitives::consensus::{ConsensusMessage, H2V4ChainIdentity, TimeoutMessage};

    const IDENTITY: H2V4ChainIdentity = H2V4ChainIdentity { chain_id: 9, genesis_hash: alloy_primitives::B256::repeat_byte(9) };

    fn member(set: &ValidatorSet, index: u32) -> Member {
        Member {
            identity: IDENTITY,
            signing: ConsensusSigningProfile::H2V4(IDENTITY),
            validators: set.clone(),
            index,
            tenure: 1,
            rotate_from: None,
            epoch_length: 0,
            profile1: false,
            frame_blocks: false,
        }
    }

    /// Member `me` of `keys` after a start on `dir`, as `h2_validator` makes it.
    fn started(
        dir: &std::path::Path,
        keys: &[BlsSecretKey],
        me: u32,
        floor: Option<u64>,
    ) -> (ConsensusEngine, mpsc::Receiver<EngineOutput>) {
        let info = |key: &BlsSecretKey| ValidatorInfo {
            address: alloy_primitives::Address::ZERO,
            bls_public_key: key.public_key(),
            p2p_peer_id: None,
        };
        let set = ValidatorSet::new(&keys.iter().map(info).collect::<Vec<_>>(), 1);
        let store = ConsensusStore::open(dir).expect("open");
        let member = member(&set, me);
        let start = MemberStart::check(&store, StartAs::Plain(floor), ElHead::GENESIS).expect("not refused");
        let begun = start.begin(&store, &set, member.signing, &member).expect("written");
        let (output, sent) = mpsc::channel(256);
        let key = keys[me as usize].clone();
        let parts = EngineParts { index: me, key, set, base_timeout_ms: 1_000, max_timeout_ms: 4_000, output };
        let mut engine = engine(parts, begun.loaded, Arc::new(begun.vote_log));
        start.set_floor(&mut engine).expect("in force");
        engine.enable_h2_v4_signing(IDENTITY);
        (engine, sent)
    }

    /// Killed right behind the send of a Timeout or a `NewView`, in a view entered
    /// step by step or by a jump: the next start restores a record that covers
    /// it, and the message shows nothing when it comes back.
    #[test]
    fn what_was_sent_before_a_kill_shows_nothing_after_the_start() {
        let keys = four_keys();
        let mut kinds = std::collections::BTreeMap::new();
        for me in 0..4u32 {
            for views in [&[1u64, 2, 3, 4][..], &[9], &[9, 10, 40]] {
                let dir = tempfile::tempdir().expect("a dir");
                let (mut engine, mut sent) = started(dir.path(), &keys, me, Some(0));
                for &view in views {
                    if view == engine.current_view() {
                        engine.on_timeout().expect("the timer");
                    }
                    for sender in (0..4u32).filter(|sender| *sender != me) {
                        let profile = ConsensusSigningProfile::H2V4(IDENTITY);
                        let signature = profile.sign(&keys[sender as usize], &profile.timeout_message(view));
                        let timeout = TimeoutMessage { view, high_qc: QuorumCertificate::genesis(), sender, signature };
                        // The one that comes after the view has ended is late.
                        let _ = engine.process_event(ConsensusEvent::Message(ConsensusMessage::Timeout(timeout)));
                    }
                    assert_eq!(engine.current_view(), view + 1);
                    // The disk as it is now is what a kill leaves.
                    let killed = tempfile::tempdir().expect("a dir");
                    for file in std::fs::read_dir(dir.path()).expect("read").map(|file| file.expect("a file")) {
                        if file.file_type().expect("a type").is_file() {
                            std::fs::copy(file.path(), killed.path().join(file.file_name())).expect("a copy");
                        }
                    }
                    let (mut next, _outputs) = started(killed.path(), &keys, me, None);
                    while let Ok(output) = sent.try_recv() {
                        let EngineOutput::BroadcastMessage(message) = output else { continue };
                        let at = match &message {
                            ConsensusMessage::Timeout(own) if own.sender == me => {
                                assert!(next.last_voted_view().min(next.last_commit_voted_view()) >= own.view);
                                ("Timeout", own.view)
                            }
                            ConsensusMessage::NewView(own) if own.leader == me => {
                                assert!(next.current_view() >= own.view);
                                ("NewView", own.view)
                            }
                            _ => continue,
                        };
                        *kinds.entry(at.0).or_insert(0) += 1;
                        next.note_shown(&message, None);
                        assert_eq!((next.own_key_record(), next.vote_floor()), (None, &VoteFloor::At(0)), "{me}: {at:?}");
                    }
                }
            }
        }
        assert_eq!(kinds.into_keys().collect::<Vec<_>>(), ["NewView", "Timeout"]);
    }

    fn four_keys() -> Vec<BlsSecretKey> {
        (0..4u8).map(|i| BlsSecretKey::key_gen(&[0x50 + i; 32]).expect("a key")).collect()
    }

    /// What says which vote floor a member has, or asked for.
    fn floors(dir: &std::path::Path) -> Vec<Option<Vec<u8>>> {
        ["vote-floor.bin", "vote-abstain.bin", "vote-floor-request"].iter().map(|file| std::fs::read(dir.join(file)).ok()).collect()
    }

    fn plan(dir: &std::path::Path, floor: Option<u64>) -> StartPlan {
        let store = ConsensusStore::open(dir).expect("open");
        MemberStart::check(&store, StartAs::Plain(floor), ElHead::GENESIS).expect("not refused").plan().clone()
    }

    fn own_halt(state: OwnKeyState) -> OwnKeyRecord {
        OwnKeyRecord { state, view: 30, counted: true, messages: Vec::new(), floor_lost: false }
    }

    /// A plain start of a member whose directory shows `halt` and nothing else
    /// of one: it runs, signs nothing, and has no floor written or taken, with
    /// one in the command or without.
    fn runs_halted(halt: &str) {
        let keys = four_keys();
        for floor in [None, Some(0), Some(3), Some(90)] {
            let dir = tempfile::tempdir().expect("a dir");
            let (mut engine, mut sent) = started(dir.path(), &keys, 0, Some(0));
            engine.on_timeout().expect("the timer");
            assert!(sent.try_recv().is_ok(), "it signs before the halt");
            drop(engine);
            let own_key = match halt {
                "a second signer" => Some(OwnKeyState::SecondSigner),
                "two signatures" => Some(OwnKeyState::DoubleSigned),
                _ => None,
            };
            if let Some(state) = own_key {
                let log = ConsensusStore::open(dir.path()).expect("open").vote_log().expect("log");
                log.record_own_key(&own_halt(state)).expect("written");
            } else {
                std::fs::write(dir.path().join(halt), b"{").expect("a halt");
            }
            let before = floors(dir.path());

            let plan = plan(dir.path(), floor);
            assert!(plan.is_halted() && plan.halt_warning().is_some_and(|text| text.contains("goes on, halted")), "{floor:?}");
            assert_eq!(plan.floor_warning().is_some_and(|text| text.contains("does nothing here")), floor.is_some());
            assert_eq!(floors(dir.path()), before, "{floor:?}: the check writes no floor");

            let (mut engine, mut sent) = started(dir.path(), &keys, 0, floor);
            assert!(engine.vote_floor().is_abstaining(), "{floor:?}");
            engine.on_timeout().expect("the timer");
            let execution = halt.starts_with("execution-halt") || halt.starts_with("refused-commit");
            assert!(!engine.announce_view_after_restart().expect("nothing to say"));
            let profile = ConsensusSigningProfile::H2V4(IDENTITY);
            let signature = profile.sign(&keys[0], &profile.timeout_message(60));
            let own = TimeoutMessage { view: 60, high_qc: QuorumCertificate::genesis(), sender: 0, signature };
            engine.note_shown(&ConsensusMessage::Timeout(own), None);
            while let Ok(output) = sent.try_recv() {
                assert!(!matches!(output, EngineOutput::BroadcastMessage(_) | EngineOutput::SendToValidator(..)), "{output:?}");
            }
            if execution {
                // This halt can end, so what was heard is kept for the time after it.
                assert_eq!(engine.own_key_record().map(|heard| (heard.state, heard.view)), Some((OwnKeyState::Waits, 60)));
            } else {
                assert_eq!(floors(dir.path()), before, "{floor:?}: no floor");
            }
        }
    }

    fn own_timeout(keys: &[BlsSecretKey], view: u64) -> ConsensusMessage {
        let profile = ConsensusSigningProfile::H2V4(IDENTITY);
        let signature = profile.sign(&keys[0], &profile.timeout_message(view));
        ConsensusMessage::Timeout(TimeoutMessage { view, high_qc: QuorumCertificate::genesis(), sender: 0, signature })
    }

    fn heard(dir: &std::path::Path) -> Option<(OwnKeyState, u64, bool)> {
        let evidence = crate::persistence::looked_at(dir, |store| store.start_evidence().expect("read"));
        evidence.own_key.map(|heard| (heard.state, heard.view, heard.counted))
    }

    /// A member halted on a refused commit listens on, over restarts too: the
    /// first message of its key above what its directory names is counted and a
    /// further one raises the view. When the halt is over the member waits.
    #[test]
    fn a_member_halted_on_a_refused_commit_listens_and_waits_after_it() {
        let (dir, keys) = (tempfile::tempdir().expect("a dir"), four_keys());
        let (mut engine, _sent) = started(dir.path(), &keys, 0, Some(0));
        engine.on_timeout().expect("the timer");
        drop(engine);
        std::fs::write(dir.path().join("execution-halt.json"), b"{}").expect("a halt");
        let (mut engine, _sent) = started(dir.path(), &keys, 0, None);
        engine.note_shown(&own_timeout(&keys, 1), None);
        assert_eq!(heard(dir.path()), None, "its own, on record");
        for (view, highest) in [(40, 40), (30, 40), (50, 50)] {
            engine.note_shown(&own_timeout(&keys, view), None);
            assert_eq!(heard(dir.path()), Some((OwnKeyState::Waits, highest, true)), "{view}");
        }
        drop(engine);
        let (mut engine, _sent) = started(dir.path(), &keys, 0, None);
        engine.note_shown(&own_timeout(&keys, 45), None);
        engine.note_shown(&own_timeout(&keys, 60), None);
        assert_eq!(heard(dir.path()), Some((OwnKeyState::Waits, 60, true)), "after a restart");
        assert_eq!(engine.vote_floor(), &VoteFloor::Abstaining);
        drop(engine);
        std::fs::remove_file(dir.path().join("execution-halt.json")).expect("over");
        assert!(matches!(plan(dir.path(), None).floor, FloorStart::AbstainUnder(60)));
        let (engine, _sent) = started(dir.path(), &keys, 0, None);
        assert_eq!(engine.vote_floor(), &VoteFloor::Given(60));
    }

    /// Both halts stand, and the end of the one on the refused commit leaves the
    /// other: the member does not sign, and a start with a floor is refused.
    #[test]
    fn the_end_of_the_halt_on_a_refused_commit_leaves_the_one_on_two_signatures() {
        let (dir, keys) = (tempfile::tempdir().expect("a dir"), four_keys());
        drop(started(dir.path(), &keys, 0, Some(0)));
        std::fs::write(dir.path().join("execution-halt.json"), b"{}").expect("a halt");
        let log = ConsensusStore::open(dir.path()).expect("open").vote_log().expect("log");
        log.record_own_key(&own_halt(OwnKeyState::DoubleSigned)).expect("written");
        drop(log);
        std::fs::remove_file(dir.path().join("execution-halt.json")).expect("over");
        assert!(plan(dir.path(), None).is_halted());
        let refused = ConsensusStore::open(dir.path()).expect("open").check_start_rules(None, ElHead::GENESIS);
        assert!(matches!(refused, Err(StoreError::DoubleSigned { .. })));
    }

    #[test]
    fn a_member_with_the_halt_file_runs_halted() {
        runs_halted("safety-halt.json");
    }

    #[test]
    fn a_member_with_a_begun_halt_file_runs_halted() {
        runs_halted("safety-halt.json.tmp");
    }

    #[test]
    fn a_member_with_the_halt_record_runs_halted() {
        runs_halted("fork-evidence.json");
    }

    #[test]
    fn a_member_with_a_begun_halt_record_runs_halted() {
        runs_halted("fork-evidence.json.tmp");
    }

    #[test]
    fn a_member_with_the_record_of_a_refused_commit_runs_halted() {
        for halt in ["execution-halt.json", "execution-halt.json.tmp", "refused-commit.json", "refused-commit.json.tmp"] {
            runs_halted(halt);
        }
    }

    #[test]
    fn a_member_halted_on_its_own_key_runs_halted() {
        for halt in ["own-key-halt.json", "a second signer", "two signatures"] {
            runs_halted(halt);
        }
    }

    /// Halted on messages of its own key it takes no collected floor either.
    #[test]
    fn a_member_halted_on_its_own_key_takes_no_collected_floor() {
        let (dir, keys) = (tempfile::tempdir().expect("a dir"), four_keys());
        drop(started(dir.path(), &keys, 0, Some(0)));
        let log = ConsensusStore::open(dir.path()).expect("open").vote_log().expect("log");
        log.record_own_key(&own_halt(OwnKeyState::DoubleSigned)).expect("written");
        drop(log);
        let (mut engine, _sent) = started(dir.path(), &keys, 0, None);
        let before = floors(dir.path());
        engine.take_collected_floor(40).expect_err("halted");
        assert_eq!((floors(dir.path()), engine.vote_floor()), (before, &VoteFloor::Abstaining));
    }

    /// The vote log is gone as well: the halted start notes the loss, for the
    /// log it goes on writing would hide it from the start after the halt.
    #[test]
    fn a_loss_beside_a_halt_is_noted() {
        let (dir, keys) = (tempfile::tempdir().expect("a dir"), four_keys());
        drop(started(dir.path(), &keys, 0, Some(20)));
        std::fs::write(dir.path().join("safety-halt.json"), b"{}").expect("a halt");
        std::fs::remove_file(dir.path().join("vote-log.bin")).expect("lost");
        let (mut engine, _sent) = started(dir.path(), &keys, 0, Some(50));
        engine.on_timeout().expect("the timer");
        drop(engine);
        std::fs::remove_file(dir.path().join("safety-halt.json")).expect("moved");
        assert!(matches!(plan(dir.path(), None).floor, FloorStart::AbstainAfterLoss(20)));
    }

    /// A last commit that does not verify stops the start before its first
    /// write, and the one of a member without the bundle's anchor stops it too.
    #[test]
    fn a_commit_that_does_not_verify_stops_the_start_with_nothing_written() {
        let dir = tempfile::tempdir().expect("a dir");
        let key = BlsSecretKey::key_gen(&[5; 32]).expect("a key");
        let info = ValidatorInfo { address: alloy_primitives::Address::ZERO, bls_public_key: key.public_key(), p2p_peer_id: None };
        let set = ValidatorSet::new(&[info], 0);
        let member = member(&set, 0);
        let store = ConsensusStore::open(dir.path()).expect("open");
        let log = store.vote_log().expect("log");
        log.record_vote(7, &QuorumCertificate::genesis()).expect("a vote");
        let commit = QuorumCertificate { view: 5, ..QuorumCertificate::genesis() };
        let held = ConsensusCheckpoint {
            view: 7,
            locked_qc: QuorumCertificate::genesis(),
            last_committed_qc: commit,
            consecutive_timeouts: 0,
            last_voted_view: 7,
            last_commit_voted_view: 0,
        };
        store.save(&held).expect("a checkpoint");
        let mut start = MemberStart::check(&store, StartAs::Plain(Some(20)), ElHead::GENESIS).expect("not refused");
        let err = start.begin(&store, &set, member.signing, &member).expect_err("corrupt");
        assert!(matches!(err, MemberStartError::CorruptCommit { view: 5, .. }), "{err}");
        assert_eq!(store.vote_floor().expect("read"), VoteFloorRecord::Absent, "no floor was written");

        start.needs_the_bundle = true;
        let parts = EngineParts { index: 0, key, set, base_timeout_ms: 1_000, max_timeout_ms: 4_000, output: mpsc::channel(8).0 };
        let mut engine = engine(parts, None, Arc::new(log));
        assert!(matches!(start.take_lock(&mut engine, false), Err(MemberStartError::NoAnchor)));
        start.take_lock(&mut engine, true).expect("no lock to take");
    }
}
