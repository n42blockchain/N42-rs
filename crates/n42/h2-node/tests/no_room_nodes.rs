// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! A member whose execution layer's disk gets too full, on a real profile-1
//! chain: four `n42 node`s and four `h2_validator`s, derived test keys, no load.
//! The limit of one layer (`--room`) lies 32 GiB below what is free, so that
//! other users of the disk don't reach it, and then a file of 48 GiB is reserved
//! (no byte of it is written). The validator, whose own limit is far away, ends
//! first and the layer after it, both with exit code 6 and the reason as their
//! last line; the other three go on committing.
//!
//! ```text
//! cargo build -p n42 && cargo build -p n42-h2-node --example h2_validator
//! cargo test -p n42-h2-node --test no_room_nodes -- --ignored --nocapture
//! ```
//!
//! `N42_BIN` names another `n42`; `N42_GATE_PORT_BASE` moves the ports (23000,
//! ten for each member); `N42_GATE_KEEP=1` keeps the directory.

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use sha2::{Digest as _, Sha256};

const MEMBERS: usize = 4;
/// The member whose layer runs out of room.
const FULL: usize = 3;
const GIB: u64 = 1 << 30;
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
        let dir = profile_dir().join(format!("no-room-{}", std::process::id()));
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
        // Profile 1 refuses the N42_* knobs.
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

    fn start_el(&mut self, member: usize, room_mib: u64) {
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
        el.args(["--room", &room_mib.to_string(), "--log.file.max-files", "0", "--color", "never"]);
        self.spawn(format!("el{member}"), el);
    }

    fn start_validator(&mut self, member: usize) {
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
        v.arg("--p2p.allowlist");
        v.args(["--consensus.vote-floor", "0"]);
        v.env("RUST_LOG", "info,n42=debug");
        self.spawn(format!("v{member}"), v);
    }

    fn log(&self, label: &str) -> String {
        std::fs::read_to_string(self.dir.join(format!("{label}.log"))).unwrap_or_default()
    }

    fn tail(&self, label: &str) -> String {
        let log = self.log(label);
        let lines: Vec<&str> = log.lines().collect();
        lines[lines.len().saturating_sub(25)..].join("\n")
    }

    /// Asks until `ready` gives a value.
    fn wait<T>(&mut self, what: &str, label: &str, secs: u64, mut ready: impl FnMut(&mut Self) -> Option<T>) -> T {
        let end = Instant::now() + Duration::from_secs(secs);
        loop {
            if let Some(value) = ready(self) {
                return value;
            }
            assert!(Instant::now() < end, "{what}: not within {secs} s\n---- {label} ----\n{}", self.tail(label));
            std::thread::sleep(Duration::from_millis(200));
        }
    }

    fn commits(&self, label: &str) -> usize {
        self.log(label).lines().filter(|line| line.starts_with("COMMIT view=")).count()
    }

    /// The exit code of `label`, once it has ended.
    fn ended(&mut self, label: &str) -> Option<Option<i32>> {
        let (_, child) = self.children.iter_mut().find(|(name, _)| name == label).expect("a process");
        child.try_wait().expect("a state").map(|status| status.code())
    }
}

#[test]
#[ignore = "starts four n42 nodes and four validators, some minutes"]
fn a_member_whose_layer_runs_out_of_room_ends_in_good_order() {
    let mut nodes = Nodes::new();
    let free = n42_disk_room::free_bytes(&nodes.dir).expect("the disk");
    assert!(free > 100 * GIB, "this test needs 100 GiB free");
    let limit_mib = (free - 32 * GIB) >> 20;
    for member in 0..MEMBERS {
        nodes.start_el(member, if member == FULL { limit_mib } else { n42_disk_room::DEFAULT_ROOM_MIB });
    }
    for member in 0..MEMBERS {
        let el = format!("el{member}");
        nodes.wait("execution layer", &el, 120, |n| n.log(&el).contains("RPC auth server started").then_some(()));
        nodes.start_validator(member);
    }
    let (v, el) = (format!("v{FULL}"), format!("el{FULL}"));
    nodes.wait("commits", &v, 180, |n| {
        assert_eq!(n.ended(&v), None, "somebody else filled the disk\n{}", n.tail(&v));
        (n.commits(&v) >= 4).then_some(())
    });
    assert_eq!((nodes.ended(&v), nodes.ended(&el)), (None, None), "there is room");

    let ballast = std::fs::File::create(nodes.dir.join("ballast")).expect("ballast");
    // SAFETY: a call on an open descriptor, without pointers.
    let reserved = unsafe { libc::posix_fallocate(std::os::fd::AsRawFd::as_raw_fd(&ballast), 0, (48 * GIB) as i64) };
    assert_eq!(reserved, 0, "the space is reserved");

    let code = nodes.wait("the validator ends", &v, 40, |n| n.ended(&v));
    assert_eq!(code, Some(6));
    assert_eq!(nodes.ended(&el), None, "the layer outlives its validator");
    let code = nodes.wait("the layer ends", &el, 90, |n| n.ended(&el));
    assert_eq!(code, Some(6));
    drop(ballast);
    std::fs::remove_file(nodes.dir.join("ballast")).expect("the space is free again");
    for (label, dir) in [(&v, nodes.consensus(FULL)), (&el, nodes.home(FULL).join("el"))] {
        let log = nodes.log(label);
        let last = log.lines().last().expect("a line");
        let end = format!("free, limit {limit_mib} MiB; make room and start again, nothing else");
        assert!(last.starts_with("STOPPED: disk space: ") && last.ends_with(&end), "{last}");
        let reason = std::fs::read_to_string(dir.join("stop_reason.txt")).expect("the reason");
        assert_eq!(reason.lines().next(), Some(last));
    }

    let before = nodes.commits("v0");
    nodes.wait("the others commit", "v0", 180, |n| (n.commits("v0") >= before + 4).then_some(()));
}
