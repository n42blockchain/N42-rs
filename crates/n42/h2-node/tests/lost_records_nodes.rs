// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! A member that lost its record on a real profile-1 chain: four `n42 node`s
//! and four `h2_validator`s, derived test keys, no load. Its view entries fail
//! to be written while the first commit above its collected floor is saved; it is
//! killed there, just before the abstention ends or just after, and started
//! again. Then it commits with the others.
//!
//! The rule: `vote-floor.bin` names an ended abstention (state 12) only beside a
//! lock above the collected floor, and until then the member records no vote. The engine tests of it are in `v14_lost_records.rs`.
//!
//! Entries fail while `n42_h2_node::persistence::TEST_REFUSE_ENTRIES` exists in
//! the member's directory, in a `test-hooks` build with debug assertions only,
//! so the validator has to be built like this:
//!
//! ```text
//! cargo build -p n42 && cargo build -p n42-h2-node --example h2_validator --features test-hooks
//! cargo test -p n42-h2-node --features test-hooks --test lost_records_nodes -- --ignored --nocapture
//! ```
//!
//! `N42_BIN` names another `n42`; `N42_GATE_PORT_BASE` moves the ports (23000,
//! ten for each member); `N42_GATE_KEEP=1` keeps the directory.
#![cfg(all(feature = "test-hooks", debug_assertions))]

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use n42_h2_node::persistence::{ConsensusStore, TEST_REFUSE_ENTRIES};
use sha2::{Digest as _, Sha256};

const MEMBERS: usize = 4;
/// The member that loses its record.
const LOST: usize = 3;
/// The lines of a vote and of a commit vote, each written before it is sent.
const VOTES: [&str; 2] = ["sending vote to leader", "commit vote released after durable lock"];
const JWT: &str = "4242424242424242424242424242424242424242424242424242424242424242";

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..")
}

fn profile_dir() -> PathBuf {
    let exe = std::env::current_exe().expect("test binary path");
    exe.ancestors().find(|dir| dir.join("examples").is_dir()).expect("target profile directory").to_path_buf()
}

fn port(member: usize, which: usize) -> usize {
    let base = std::env::var("N42_GATE_PORT_BASE").ok().and_then(|v| v.parse().ok()).unwrap_or(23_000);
    base + 10 * member + which
}

fn node_key(member: usize) -> [u8; 32] {
    Sha256::digest(format!("n42-profile1-rs-node-key-{member}")).into()
}

fn address(member: usize) -> String {
    let secret = libp2p::identity::secp256k1::SecretKey::try_from_bytes(node_key(member)).expect("a key");
    let key = libp2p::identity::Keypair::from(libp2p::identity::secp256k1::Keypair::from(secret));
    format!("/ip4/127.0.0.1/tcp/{}/p2p/{}", port(member, 0), key.public().to_peer_id())
}

fn private(path: &Path, text: &str) {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let mut file = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path).expect("key file");
    file.write_all(text.as_bytes()).expect("key file");
}

/// The processes and their directory; both go on every exit path.
struct Nodes {
    dir: PathBuf,
    children: Vec<(String, Child)>,
}

impl Drop for Nodes {
    fn drop(&mut self) {
        for (_, child) in &mut self.children {
            let _ = child.kill();
            let _ = child.wait();
        }
        if std::env::var_os("N42_GATE_KEEP").is_none() {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }
}

impl Nodes {
    fn new() -> Self {
        let dir = profile_dir().join(format!("lost-records-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("scratch dir");
        let source = repo().join("crates/n42/qmdb-reth/testdata/profile1/genesis_8s_am39.json");
        let mut genesis: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(source).expect("genesis")).expect("json");
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).expect("a clock").as_secs();
        genesis["timestamp"] = format!("0x{now:x}").into();
        std::fs::write(dir.join("genesis.json"), genesis.to_string()).expect("genesis");
        std::fs::write(dir.join("jwt.hex"), JWT).expect("jwt");
        for member in 0..MEMBERS {
            let home = dir.join(format!("m{member}"));
            std::fs::create_dir_all(&home).expect("member dir");
            let bls = Sha256::digest(format!("n42-profile1-test-validator-{member}"));
            private(&home.join("bls.key"), &format!("0x00{}", alloy_primitives::hex::encode(&bls[1..])));
            private(&home.join("node.key"), &alloy_primitives::hex::encode(node_key(member)));
        }
        Self { dir, children: Vec::new() }
    }

    fn home(&self, member: usize) -> PathBuf {
        self.dir.join(format!("m{member}"))
    }

    fn consensus(&self, member: usize) -> PathBuf {
        self.home(member).join("consensus")
    }

    fn spawn(&mut self, label: String, mut command: Command) {
        // Profile 1 refuses the N42_* knobs, this test's own among them.
        for (name, _) in std::env::vars_os() {
            if name.to_string_lossy().starts_with("N42_") {
                command.env_remove(name);
            }
        }
        let log = std::fs::File::create(self.dir.join(format!("{label}.log"))).expect("log file");
        command.stdout(log.try_clone().expect("log")).stderr(log).stdin(Stdio::null());
        let child = command.spawn().unwrap_or_else(|err| panic!("{label}: {err}"));
        self.children.push((label, child));
    }

    fn start_el(&mut self, member: usize) {
        let n42 = std::env::var_os("N42_BIN").map_or_else(|| profile_dir().join("n42"), PathBuf::from);
        assert!(n42.exists(), "{} is missing: cargo build -p n42 (or set N42_BIN)", n42.display());
        let mut el = Command::new(n42);
        el.args(["node", "--datadir"]).arg(self.home(member).join("el")).arg("--chain").arg(self.dir.join("genesis.json"));
        el.args(["--authrpc.addr", "127.0.0.1", "--authrpc.port", &port(member, 2).to_string(), "--authrpc.jwtsecret"]);
        el.arg(self.dir.join("jwt.hex"));
        el.args(["--http", "--http.addr", "127.0.0.1", "--http.port", &port(member, 1).to_string()]);
        el.args(["--http.api", "eth,net,web3,txpool", "--ipcdisable", "--port", &port(member, 3).to_string()]);
        el.args(["--discovery.port", &port(member, 3).to_string(), "--disable-discovery", "--no-persist-peers"]);
        el.args(["--max-inbound-peers", "0", "--max-outbound-peers", "0", "--disable-tx-gossip"]);
        el.args(["--log.file.max-files", "0", "--color", "never"]);
        self.spawn(format!("el{member}"), el);
    }

    fn start_validator(&mut self, member: usize, run: &str, floor: Option<u64>) {
        let validator = profile_dir().join("examples/h2_validator");
        let home = self.home(member);
        let mut v = Command::new(validator);
        v.arg("--datadir").arg(self.consensus(member)).arg("--chain").arg(self.dir.join("genesis.json"));
        v.args(["--index", &member.to_string(), "--bls-key-file"]).arg(home.join("bls.key"));
        v.arg("--node-key").arg(home.join("node.key"));
        v.args(["--el", &format!("http://127.0.0.1:{}", port(member, 2))]);
        v.args(["--el-rpc", &format!("http://127.0.0.1:{}", port(member, 1)), "--jwt"]).arg(self.dir.join("jwt.hex"));
        v.args(["--listen", &format!("/ip4/127.0.0.1/tcp/{}", port(member, 0)), "--propose"]);
        for other in (0..MEMBERS).filter(|other| *other != member) {
            v.args(["--peer", &address(other)]);
        }
        v.args(["--p2p.allowlist", "--consensus.floor-from-reports"]);
        if let Some(floor) = floor {
            v.args(["--consensus.vote-floor", &floor.to_string()]);
        }
        v.env("RUST_LOG", "info,n42=debug");
        self.spawn(format!("v{member}{run}"), v);
    }

    /// SIGKILL.
    fn kill(&mut self, label: &str) {
        let at = self.children.iter().position(|(name, _)| name == label).expect("a running process");
        let (_, mut child) = self.children.remove(at);
        child.kill().expect("killed");
        child.wait().expect("reaped");
    }

    fn log(&self, label: &str) -> String {
        std::fs::read_to_string(self.dir.join(format!("{label}.log"))).unwrap_or_default()
    }

    fn tail(&self, label: &str) -> String {
        let log = self.log(label);
        let lines: Vec<&str> = log.lines().collect();
        lines[lines.len().saturating_sub(25)..].join("\n")
    }

    /// Asks until `ready` gives a value; the member's record is checked each time.
    fn wait<T>(&self, what: &str, label: &str, secs: u64, mut ready: impl FnMut(&Self) -> Option<T>) -> T {
        let end = Instant::now() + Duration::from_secs(secs);
        loop {
            if let Some(value) = ready(self) {
                println!("{what}: {:?}", self.record(LOST));
                return value;
            }
            assert!(Instant::now() < end, "{what}: not within {secs} s\n---- {label} ----\n{}", self.tail(label));
            std::thread::sleep(Duration::from_millis(200));
        }
    }

    /// The views that the lines of `label` with `what` in them name.
    fn views(&self, label: &str, what: &str) -> Vec<u64> {
        let log = self.log(label).replace('\x1b', "");
        let view_of = |line: &str| {
            // Between colour codes, if there are any: `[3mview[0m[2m=[0m7`.
            let line = line.replace("[3m", "").replace("[2m", "").replace("[0m", "");
            line.split_whitespace().find_map(|field| field.strip_prefix("view=")?.parse().ok())
        };
        log.lines().filter(|line| line.contains(what)).filter_map(view_of).collect()
    }

    /// [`Self::record`] of the member under test, after a floor of `collected`,
    /// with the log of its process. In the record a vote and a commit vote of
    /// one view look like a Timeout, which the floor does not bar: the log
    /// tells them apart. It is read after the record, and the line of a Timeout
    /// is written before its record, which a later process finds.
    fn checked(&self, label: &str, collected: u64) -> Option<Record> {
        let record = self.record(LOST)?.check(collected);
        if record.state == ENDED {
            for what in VOTES {
                let votes = self.views(label, what);
                assert!(votes.iter().all(|view| *view > record.floor), "{what} at or below the floor: {votes:?}, {record:?}");
            }
            let timed_out = |label: &str| self.views(label, "view timed out").contains(&record.signed);
            assert!(
                record.signed == 0 || record.signed > record.floor || ["v3-lost", "v3-back"].into_iter().any(timed_out),
                "signed at or below its floor, and no Timeout: {record:?}"
            );
        }
        Some(record)
    }

    /// What `member`'s disk says, read as a start would, from a copy. The floor
    /// file is copied first: the lock beside it can only be a later one.
    fn record(&self, member: usize) -> Option<Record> {
        let (from, to) = (self.consensus(member), self.dir.join("copy"));
        let _ = std::fs::remove_dir_all(&to);
        std::fs::create_dir_all(&to).expect("copy");
        let floor = std::fs::read(from.join("vote-floor.bin")).ok()?;
        for name in ["vote-log.bin", "consensus-checkpoint.json"] {
            if let Ok(bytes) = std::fs::read(from.join(name)) {
                std::fs::write(to.join(name), bytes).expect("copy");
            }
        }
        let loaded = ConsensusStore::open(&to).expect("open").load().ok()?;
        Some(Record {
            state: floor[8],
            floor: u64::from_le_bytes(floor[9..17].try_into().expect("8 bytes")),
            lock: loaded.as_ref().map_or(0, |c| c.locked_qc.view),
            committed: loaded.as_ref().map_or(0, |c| c.last_committed_qc.view),
            view: loaded.as_ref().map_or(0, |c| c.view),
            signed: loaded.as_ref().map_or(0, |c| c.last_voted_view.max(c.last_commit_voted_view)),
            voted: loaded.as_ref().filter(|c| c.last_voted_view > c.last_commit_voted_view).map_or(0, |c| c.last_voted_view),
        })
    }
}

/// The state in `vote-floor.bin` of an abstention that ended with a floor from view
/// reports; 3 is a floor collected and not ended.
const ENDED: u8 = 12;

/// `vote-floor.bin` and the rest of it.
#[derive(Debug, Clone, Copy)]
struct Record {
    state: u8,
    floor: u64,
    lock: u64,
    committed: u64,
    view: u64,
    /// The highest view with a vote, a commit vote or a Timeout.
    signed: u64,
    /// The highest view with a vote, when nothing else was signed there: a
    /// Timeout, which the floor does not bar, counts as both votes.
    voted: u64,
}

impl Record {
    /// After a floor of `collected`: an ended abstention has a commit and its lock
    /// above that one on record, whether it has signed yet or not, a floor in force
    /// that is no lower, and votes above it alone. Nothing is signed before the end.
    fn check(self, collected: u64) -> Self {
        let ended = self.state == ENDED;
        assert!(ended || self.state == 3, "neither a collected floor nor the end of that wait: {self:?}");
        assert!(!ended || self.committed > collected, "the abstention ended without a commit above {collected}: {self:?}");
        assert!(!ended || self.lock > collected, "the abstention ended without a lock above {collected}: {self:?}");
        assert!(self.floor >= collected, "the floor is below the collected one, {collected}: {self:?}");
        assert!(ended || self.signed == 0, "signed while it abstains: {self:?}");
        assert!(!ended || self.voted == 0 || self.voted > self.floor, "voted at or below its floor: {self:?}");
        self
    }
}

#[test]
#[ignore = "starts four n42 nodes and four validators, some minutes"]
fn an_abstention_ends_only_with_its_lock_on_nodes_whose_entry_writes_failed() {
    let mut nodes = Nodes::new();
    for member in 0..MEMBERS {
        nodes.start_el(member);
    }
    for member in 0..MEMBERS {
        nodes.wait("execution layer", &format!("el{member}"), 120, |n| {
            n.log(&format!("el{member}")).contains("RPC auth server started").then_some(())
        });
        nodes.start_validator(member, "", Some(0));
    }
    let before = nodes.wait("commits", "v3", 180, |n| n.record(LOST).filter(|r| r.committed >= 4));
    for what in VOTES {
        assert!(!nodes.views("v3", what).is_empty(), "no line of `{what}` is read from the log");
    }

    nodes.kill("v3");
    std::fs::remove_dir_all(nodes.consensus(LOST)).expect("the loss");
    nodes.start_validator(LOST, "-lost", None);
    let collected = nodes.wait("floor collected", "v3-lost", 120, |n| n.record(LOST).filter(|r| r.state == 3));
    assert!(collected.floor >= before.view, "{collected:?} after {before:?}");
    let above = nodes.wait("a view above the floor that another leads", "v3-lost", 400, |n| {
        // A view this member leads has no commit: it proposes nothing yet.
        n.checked("v3-lost", collected.floor).filter(|r| r.view > r.floor && r.view % MEMBERS as u64 != LOST as u64)
    });
    assert_eq!(above.state, 3, "no commit above the floor yet: {above:?}");
    let switch = nodes.consensus(LOST).join(TEST_REFUSE_ENTRIES);
    std::fs::write(&switch, b"").expect("the switch");

    // The commit of that view is saved, the view after it is not entered, and
    // the lock is above the floor by the PrepareQC. A third failed write in a
    // row would stop the validator, so not for longer.
    let stuck = nodes.wait("a commit without its entry", "v3-lost", 60, |n| {
        n.checked("v3-lost", collected.floor).filter(|r| r.committed > collected.floor)
    });
    assert!(nodes.log("v3-lost").contains("test switch"), "no entry write was refused");
    assert_eq!((stuck.view, stuck.lock), (above.view, stuck.committed), "{stuck:?}");
    nodes.kill("v3-lost");
    // The end follows the commit within a moment, so either state is found; the
    // floor of an ended one covers the view that the commit enters.
    let killed = nodes.checked("v3-lost", collected.floor).expect("a record");
    assert!(killed.state == 3 || killed.floor > killed.committed, "{killed:?}");
    println!("killed {}: {killed:?}", if killed.state == 3 { "while it abstained" } else { "after the abstention had ended" });
    std::fs::remove_file(&switch).expect("the switch");
    nodes.start_validator(LOST, "-back", None);
    let back = nodes.wait("commits again", "v3-back", 400, |n| {
        n.checked("v3-back", collected.floor).filter(|r| r.state == ENDED && r.committed > killed.committed + 1)
    });
    assert!(back.floor >= killed.floor, "the floor went down: {killed:?}, {back:?}");
    println!("killed at {killed:?}, commits again at {back:?}");
}
