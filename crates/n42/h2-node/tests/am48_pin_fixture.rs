// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! AM48 step 3 on consensus state written by the production pin c603986c0
//! (`crates/n42/h2-consensus/testdata/profile1/AM48/pin-c603986c0/`): the
//! restart path `h2_validator` takes (`ConsensusStore::load`, the engine
//! restore, H2-v4 signing, the entry certificates, `repair_restart_view`)
//! resumes where the pin stopped, with the pin's watermarks, and repairs
//! nothing; a lock relabelled above the view in the same files refuses the
//! start.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use alloy_primitives::{b256, Address, B256};
use n42_h2_consensus::{ConsensusEngine, ConsensusError, ConsensusResult, EpochManager, ValidatorInfo, ValidatorSet};
use n42_h2_node::ConsensusStore;
use n42_h2_primitives::bls::{BlsPublicKey, BlsSecretKey};
use n42_h2_primitives::consensus::H2V4ChainIdentity;
use sha2::{Digest, Sha256};
use tokio::sync::mpsc;

const FIXTURE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../h2-consensus/testdata/profile1/AM48/pin-c603986c0");
const FILES: [&str; 3] = ["consensus-checkpoint.json", "vote-log.bin", "vote-floor.bin"];

/// The test chain the pin wrote on (chain 4375; its genesis's public set).
const ID: H2V4ChainIdentity = H2V4ChainIdentity {
    chain_id: 4375,
    genesis_hash: b256!("01c7c6d123c7c606cc3e4967f686f5c06bf2049f55f49ded79ef8fad7f52d839"),
};
const SET: [(&str, &str); 4] = [
    (
        "076d79017bf698cfb25a8cceba33cfa485e13694",
        "a7aaeffaf19cb1b55dc5b8ae149d90ba052486225c76c538515d7e84dc06b888238481e05d0151c2e8c4d5a2989dfd8e",
    ),
    (
        "2a358b2e46a294683c673bef5a8efedbc2abecca",
        "aafee4aad202f521ac8b5d58e79b6ccd8a2faed22c9d40e2696e81df8c55100a427a4ac2df75f1e56f9c0898c33858bc",
    ),
    (
        "0de47a269ee40eeb89d855f8dedfb3ce4f560ef0",
        "a3a17cf6222e4f8502cb31398278110ef9d490f8f2cba47fbf55ff896f85235bc604aa2995cebad8ec3ba39eff056368",
    ),
    (
        "671830c299e8139761e9758e463dd168a8c6d8e0",
        "b6dfa5953f58377dc30e82489ef9f0ffd82883ddfd13d3165ba9f5fadd2162dd1ff1e50887949ddaaacd0d1e42cba0bf",
    ),
];
/// The member that wrote the files.
const INDEX: u32 = 1;
const BASE: u64 = 12_000;
const MAX: u64 = 60_000;
/// The block of the lock QC of view 93 the vote log holds.
const LOCK_93: B256 = b256!("e3ef6ab4b96bb713ab4b8c2e99e888636c25f76606871b5e2f8ba242c6fa1155");

fn set() -> ValidatorSet {
    let infos: Vec<ValidatorInfo> = SET
        .iter()
        .map(|(address, key)| {
            let key: [u8; 48] = hex::decode(key).expect("hex").try_into().expect("48 bytes");
            ValidatorInfo {
                address: address.parse::<Address>().expect("address"),
                bls_public_key: BlsPublicKey::from_bytes(&key).expect("a public key"),
                p2p_peer_id: None,
            }
        })
        .collect();
    ValidatorSet::new(&infos, 1)
}

struct TempDir(PathBuf);

impl TempDir {
    /// A scratch copy of the fixture: the store opens the vote log for writing.
    fn with_fixture(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!("n42-am48-pin-fixture-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("scratch dir");
        for file in FILES {
            std::fs::copy(Path::new(FIXTURE).join(file), path.join(file)).expect("copy a fixture file");
        }
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// `h2_validator`'s restart on a profile-1 chain with H2-v4 signing. The
/// secret key is a stand-in: nothing is signed on this path.
fn restart(dir: &Path) -> ConsensusResult<ConsensusEngine> {
    let store = ConsensusStore::open(dir).expect("open");
    let loaded = store.load().expect("load").expect("a checkpoint");
    let (tx, _rx) = mpsc::channel(4096);
    let mut e = ConsensusEngine::with_recovered_state_and_vote_log(
        INDEX,
        BlsSecretKey::key_gen(&[0x48; 32]).expect("key"),
        EpochManager::new(set()),
        BASE,
        MAX,
        tx,
        loaded.view,
        loaded.locked_qc,
        loaded.last_committed_qc,
        loaded.consecutive_timeouts,
        loaded.last_voted_view,
        loaded.last_commit_voted_view,
        Arc::new(store.vote_log().expect("vote log")),
    );
    e.enable_h2_v4_signing(ID);
    e.epoch_manager_mut().set_fixed_validator_set(true);
    e.restore_entry_certificates_with_domains(store.entry_certificates_with_domains().expect("entries"));
    e.repair_restart_view().map(|_| e)
}

#[test]
fn the_fixture_is_byte_exact() {
    let sums = std::fs::read_to_string(Path::new(FIXTURE).join("SHA256SUMS")).expect("SHA256SUMS");
    for file in FILES {
        let digest = hex::encode(Sha256::digest(std::fs::read(Path::new(FIXTURE).join(file)).expect("read")));
        let listed = sums.lines().find_map(|line| line.strip_suffix(&format!("  {file}"))).expect("listed");
        assert_eq!(digest, listed, "{file} does not match SHA256SUMS");
    }
}

/// The values recorded from the pin's journal: the checkpoint lags the vote
/// log by one view (view 93 voted and commit-voted, the Decide not seen), so
/// the load takes the log: V = 93, L = 93, C = 92, lvv = lcvv = 93.
#[test]
fn the_pin_state_loads_with_the_recorded_watermarks() {
    let dir = TempDir::with_fixture("load");
    let raw: serde_json::Value =
        serde_json::from_slice(&std::fs::read(dir.0.join("consensus-checkpoint.json")).expect("read")).expect("json");
    let pick = |k: &str| raw[k].as_u64().expect(k);
    assert_eq!((pick("view"), pick("last_voted_view"), pick("last_commit_voted_view")), (93, 92, 92), "as the pin wrote it");
    assert_eq!((raw["locked_qc"]["view"].as_u64(), raw["last_committed_qc"]["view"].as_u64()), (Some(92), Some(92)));

    let loaded = ConsensusStore::open(&dir.0).expect("open").load().expect("load").expect("a checkpoint");
    assert_eq!(loaded.view, 93, "restart view");
    assert_eq!((loaded.last_voted_view, loaded.last_commit_voted_view), (93, 93), "lvv / lcvv from the vote log");
    assert_eq!((loaded.locked_qc.view, loaded.locked_qc.block_hash), (93, LOCK_93), "L = V, from the vote log");
    assert_eq!(loaded.last_committed_qc.view, 92, "C absent for view 93");
    assert_eq!(loaded.consecutive_timeouts, 0);
}

/// The 1.5b repair on the pin's state: nothing above the view, so nothing
/// is re-verified or moved; the engine resumes at 93 with the pin's
/// watermarks, its entry journal entering 93 and highest signed 93.
#[test]
fn the_restart_repair_leaves_the_pin_state_as_it_is() {
    let dir = TempDir::with_fixture("repair");
    let engine = restart(&dir.0).expect("the pin state starts");
    assert_eq!(engine.current_view(), 93, "restart view");
    assert_eq!((engine.last_voted_view(), engine.last_commit_voted_view()), (93, 93), "watermarks");
    assert_eq!((engine.locked_qc().view, engine.last_committed_qc().view), (93, 92), "L = V, C below");
    assert_eq!((engine.journalled_enter(), engine.highest_signed_view()), (93, 93), "entry journal");
    assert_eq!(engine.consecutive_timeouts(), 0);
    drop(engine);
    let again = ConsensusStore::open(&dir.0).expect("open").load().expect("load").expect("a checkpoint");
    assert_eq!((again.view, again.last_voted_view, again.last_commit_voted_view), (93, 93, 93), "nothing written");
}

/// The tamper tripwire on the same files: the checkpoint's lock relabelled
/// above the restart view does not re-verify, so the start is refused and
/// nothing moves.
#[test]
fn a_relabelled_lock_above_the_view_refuses_the_start() {
    let dir = TempDir::with_fixture("tamper");
    let path = dir.0.join("consensus-checkpoint.json");
    let mut raw: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).expect("read")).expect("json");
    raw["locked_qc"]["view"] = serde_json::json!(99);
    std::fs::write(&path, serde_json::to_vec_pretty(&raw).expect("encode")).expect("write");
    let Err(err) = restart(&dir.0) else { panic!("a relabelled lock above the view must refuse the start") };
    assert!(matches!(err, ConsensusError::InvalidQC { view: 99, .. }), "{err}");
    assert!(err.to_string().contains("1.5b"), "{err}");
    let again = ConsensusStore::open(&dir.0).expect("open").load().expect("load").expect("a checkpoint");
    assert_eq!((again.view, again.locked_qc.view), (93, 99), "nothing moved");
}
