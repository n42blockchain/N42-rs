// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Every member killed at once with a commit whose block no execution layer has
//! written: four `n42 node`s and four `h2_validator`s on a real profile-1 chain,
//! derived test keys, no load. The certificate is on each member's disk and the
//! block in its journal only. Started again, the chain goes on by itself.
//!
//! The layers miss the block because a forwarder between each validator and its
//! layer refuses the forkchoice that would make it canonical, which is what the
//! layer writes a block after. The disks are read before the second start.
//!
//! ```text
//! cargo build -p n42 && cargo build -p n42-h2-node --example h2_validator
//! cargo test -p n42-h2-node --test journal_only_commit_nodes -- --ignored --nocapture
//! ```
//!
//! `N42_BIN` names another `n42`; `N42_GATE_PORT_BASE` moves the ports (23000,
//! ten for each member); `N42_GATE_KEEP=1` keeps the directory.

use std::collections::HashSet;
use std::io::{Read as _, Write as _};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use alloy_primitives::B256;
use n42_h2_node::persistence::{ConsensusCheckpoint, ConsensusStore};
use sha2::{Digest as _, Sha256};

const MEMBERS: usize = 4;
const JWT: &str = "4242424242424242424242424242424242424242424242424242424242424242";

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..")
}

fn profile_dir() -> PathBuf {
    let exe = std::env::current_exe().expect("test binary path");
    exe.ancestors().find(|dir| dir.join("examples").is_dir()).expect("target profile directory").to_path_buf()
}

fn n42() -> PathBuf {
    let n42 = std::env::var_os("N42_BIN").map_or_else(|| profile_dir().join("n42"), PathBuf::from);
    assert!(n42.exists(), "{} is missing: cargo build -p n42 (or set N42_BIN)", n42.display());
    n42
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
    use std::os::unix::fs::OpenOptionsExt as _;
    let mut file = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path).expect("key file");
    file.write_all(text.as_bytes()).expect("key file");
}

/// The heads the layers were given, and whether a new one is refused; the
/// blocks they were given to execute, each call once.
#[derive(Default)]
struct Heads {
    given: HashSet<String>,
    executed: Vec<serde_json::Value>,
    refuse_new: bool,
    refused: usize,
}

/// Hands each request on to the layer, but for a forkchoice to a new head while
/// those are refused. Returns the port it listens on, a free one: it listens until
/// the process ends, and each test has its own.
fn forward(layer: usize, heads: Arc<Mutex<Heads>>) -> u16 {
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("a port for the forwarder");
    let port = listener.local_addr().expect("the forwarder's port").port();
    std::thread::spawn(move || {
        for client in listener.incoming().flatten() {
            let heads = Arc::clone(&heads);
            std::thread::spawn(move || {
                let _ = one_request(client, layer, &heads);
            });
        }
    });
    port
}

fn one_request(mut client: TcpStream, layer: usize, heads: &Mutex<Heads>) -> std::io::Result<()> {
    let (mut request, mut chunk) = (Vec::new(), [0u8; 65_536]);
    let (head, body) = loop {
        let read = client.read(&mut chunk)?;
        if read == 0 {
            return Ok(());
        }
        request.extend_from_slice(&chunk[..read]);
        let Some(end) = request.windows(4).position(|four| four == b"\r\n\r\n") else { continue };
        let head = String::from_utf8_lossy(&request[..end]).into_owned();
        let length = |line: &str| line.to_ascii_lowercase().strip_prefix("content-length:").and_then(|v| v.trim().parse::<usize>().ok());
        let length = head.lines().find_map(length).unwrap_or(0);
        while request.len() < end + 4 + length {
            let read = client.read(&mut chunk)?;
            if read == 0 {
                return Ok(());
            }
            request.extend_from_slice(&chunk[..read]);
        }
        break (head, request[end + 4..].to_vec());
    };
    let call = serde_json::from_slice::<serde_json::Value>(&body).unwrap_or_default();
    let method = call["method"].as_str().unwrap_or_default();
    if method.starts_with("engine_newPayload") {
        let executed = &mut heads.lock().expect("the heads").executed;
        if executed.iter().all(|known| known["params"] != call["params"]) {
            executed.push(call.clone());
        }
    }
    if method.starts_with("engine_forkchoiceUpdated") {
        let to = call["params"][0]["headBlockHash"].as_str().unwrap_or_default().to_ascii_lowercase();
        let mut heads = heads.lock().expect("the heads");
        if heads.refuse_new && !heads.given.contains(&to) {
            heads.refused += 1;
            return client.write_all(b"HTTP/1.1 503 Service Unavailable\r\ncontent-length: 0\r\nconnection: close\r\n\r\n");
        }
        heads.given.insert(to);
    }
    // One request a connection: the layer closes it after its answer.
    let mut layer = TcpStream::connect(("127.0.0.1", layer as u16))?;
    let (first, rest) = head.split_once("\r\n").unwrap_or((&head, ""));
    let rest: String =
        rest.lines().filter(|line| !line.to_ascii_lowercase().starts_with("connection:")).map(|line| format!("{line}\r\n")).collect();
    layer.write_all(format!("{first}\r\nconnection: close\r\n{rest}\r\n").as_bytes())?;
    layer.write_all(&body)?;
    std::io::copy(&mut layer, &mut client)?;
    Ok(())
}

/// The processes and their directory; both go on every exit path.
struct Nodes {
    dir: PathBuf,
    children: Vec<(String, Child)>,
    heads: Arc<Mutex<Heads>>,
    /// The port of the forwarder before the layer of each member.
    forwarders: Vec<u16>,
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
        let dir = profile_dir().join(format!("journal-only-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("scratch dir");
        let source = repo().join("crates/n42/qmdb-reth/testdata/profile1/genesis_8s_am39.json");
        let mut genesis: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(source).expect("genesis")).expect("json");
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).expect("a clock").as_secs();
        genesis["timestamp"] = format!("0x{now:x}").into();
        std::fs::write(dir.join("genesis.json"), genesis.to_string()).expect("genesis");
        std::fs::write(dir.join("jwt.hex"), JWT).expect("jwt");
        let heads = Arc::new(Mutex::new(Heads::default()));
        let mut forwarders = Vec::new();
        for member in 0..MEMBERS {
            let home = dir.join(format!("m{member}"));
            std::fs::create_dir_all(&home).expect("member dir");
            let bls = Sha256::digest(format!("n42-profile1-test-validator-{member}"));
            private(&home.join("bls.key"), &format!("0x00{}", alloy_primitives::hex::encode(&bls[1..])));
            private(&home.join("node.key"), &alloy_primitives::hex::encode(node_key(member)));
            forwarders.push(forward(port(member, 2), Arc::clone(&heads)));
        }
        Self { dir, children: Vec::new(), heads, forwarders }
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

    fn start_layers(&mut self, members: std::ops::Range<usize>, run: &str) {
        for member in members.clone() {
            let mut el = Command::new(n42());
            el.args(["node", "--datadir"]).arg(self.home(member).join("el")).arg("--chain").arg(self.dir.join("genesis.json"));
            el.args(["--authrpc.addr", "127.0.0.1", "--authrpc.port", &port(member, 2).to_string(), "--authrpc.jwtsecret"]);
            el.arg(self.dir.join("jwt.hex"));
            el.args(["--http", "--http.addr", "127.0.0.1", "--http.port", &port(member, 1).to_string()]);
            el.args(["--http.api", "eth,net,web3,txpool", "--ipcdisable", "--port", &port(member, 3).to_string()]);
            el.args(["--discovery.port", &port(member, 3).to_string(), "--disable-discovery", "--no-persist-peers"]);
            el.args(["--max-inbound-peers", "0", "--max-outbound-peers", "0", "--disable-tx-gossip"]);
            el.args(["--log.file.max-files", "0", "--color", "never"]);
            self.spawn(format!("el{member}{run}"), el);
        }
        for member in members {
            let label = format!("el{member}{run}");
            self.wait("execution layer", &label, 120, |n| n.log(&label).contains("RPC auth server started").then_some(()));
        }
    }

    fn start(&mut self, run: &str) -> Instant {
        self.start_layers(0..MEMBERS, run);
        let from = Instant::now();
        for member in 0..MEMBERS {
            let home = self.home(member);
            let mut v = Command::new(profile_dir().join("examples/h2_validator"));
            v.arg("--datadir").arg(self.consensus(member)).arg("--chain").arg(self.dir.join("genesis.json"));
            v.args(["--index", &member.to_string(), "--bls-key-file"]).arg(home.join("bls.key"));
            v.arg("--node-key").arg(home.join("node.key"));
            v.args(["--el", &format!("http://127.0.0.1:{}", self.forwarders[member])]);
            v.args(["--el-rpc", &format!("http://127.0.0.1:{}", port(member, 1)), "--jwt"]).arg(self.dir.join("jwt.hex"));
            v.args(["--listen", &format!("/ip4/127.0.0.1/tcp/{}", port(member, 0)), "--propose"]);
            for other in (0..MEMBERS).filter(|other| *other != member) {
                v.args(["--peer", &address(other)]);
            }
            v.arg("--p2p.allowlist");
            if run.is_empty() {
                v.args(["--consensus.vote-floor", "0"]);
            }
            v.env("RUST_LOG", "info,n42=debug");
            self.spawn(format!("v{member}{run}"), v);
        }
        from
    }

    /// The ports these processes and the forwarders listen on.
    fn ports(&self) -> usize {
        let out = Command::new("ss").args(["-ltnuHp"]).output().expect("ss");
        let pids: Vec<String> =
            self.children.iter().map(|(_, child)| child.id()).chain([std::process::id()]).map(|pid| format!("pid={pid},")).collect();
        String::from_utf8_lossy(&out.stdout).lines().filter(|line| pids.iter().any(|pid| line.contains(pid.as_str()))).count()
    }

    /// SIGKILL to every process, the execution layers first.
    fn kill_all(&mut self) {
        for (_, child) in &mut self.children {
            child.kill().expect("killed");
        }
        for (_, mut child) in self.children.drain(..) {
            child.wait().expect("reaped");
        }
    }

    fn log(&self, label: &str) -> String {
        std::fs::read_to_string(self.dir.join(format!("{label}.log"))).unwrap_or_default()
    }

    fn wait<T>(&self, what: &str, label: &str, secs: u64, mut ready: impl FnMut(&Self) -> Option<T>) -> T {
        let end = Instant::now() + Duration::from_secs(secs);
        loop {
            if let Some(value) = ready(self) {
                return value;
            }
            if Instant::now() >= end {
                let log = self.log(label);
                let lines: Vec<&str> = log.lines().collect();
                panic!("{what}: not within {secs} s\n---- {label} ----\n{}", lines[lines.len().saturating_sub(40)..].join("\n"));
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// What `member`'s disk says, read as a start would, from a copy.
    fn record(&self, member: usize) -> Option<ConsensusCheckpoint> {
        let (from, to) = (self.consensus(member), self.dir.join("copy"));
        let _ = std::fs::remove_dir_all(&to);
        std::fs::create_dir_all(&to).expect("copy");
        for name in ["vote-floor.bin", "vote-log.bin", "consensus-checkpoint.json"] {
            if let Ok(bytes) = std::fs::read(from.join(name)) {
                std::fs::write(to.join(name), bytes).expect("copy");
            }
        }
        ConsensusStore::open(&to).expect("open").load().ok().flatten()
    }

    /// The blocks in `member`'s journal.
    fn journal(&self, member: usize) -> Vec<(u64, B256)> {
        let dir = self.consensus(member).join(n42_h2_node::block_journal::JOURNAL_DIR);
        let name = |entry: std::io::Result<std::fs::DirEntry>| entry.ok()?.file_name().into_string().ok();
        let block = |name: String| {
            let (number, hash) = name.strip_suffix(".blk")?.split_once('-')?;
            Some((number.parse().ok()?, hash.parse().ok()?))
        };
        let mut blocks: Vec<_> = std::fs::read_dir(dir).into_iter().flatten().filter_map(name).filter_map(block).collect();
        blocks.sort_unstable();
        blocks
    }

    /// Whether the stopped layer of `member` has `hash` in its database.
    fn layer_has(&self, member: usize, hash: B256) -> bool {
        // No knob of this test's own: the chain's profile refuses it.
        let out = Command::new(n42())
            .env_remove("N42_GATE_PORT_BASE")
            .env_remove("N42_GATE_KEEP")
            .env_remove("N42_BIN")
            .args(["db", "--datadir"])
            .arg(self.home(member).join("el"))
            .arg("--chain")
            .arg(self.dir.join("genesis.json"))
            .args(["--log.file.max-files", "0", "--color", "never", "get", "mdbx", "HeaderNumbers", &hash.to_string()])
            .output()
            .expect("n42 db");
        let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
        let none = text.contains("No content for the given table key");
        assert!(out.status.success() || none, "n42 db: {text}");
        !none
    }
}

/// An execution layer serves no block by hash that it has executed and that is
/// not on its chain. All are served once its head is on them.
#[test]
#[ignore = "starts four n42 nodes and four validators, some minutes"]
fn a_layer_serves_by_hash_only_what_is_on_its_chain() {
    use n42_h2_el_rpc::{EngineApiClient, HttpTransport, JsonRpcTransport as _};
    use n42_h2_execution::ExecutionLayer as _;
    let mut nodes = Nodes::new();
    nodes.start("");
    nodes.wait("commits", "v0", 180, |n| n.record(0).filter(|r| r.last_committed_qc.view >= 5));
    nodes.kill_all();
    // A new layer is given the same blocks, and no head.
    std::fs::remove_dir_all(nodes.home(0).join("el")).expect("the layer's directory");
    nodes.start_layers(0..1, "-new");
    let calls = nodes.heads.lock().expect("the heads").executed.clone();
    let jwt = alloy_rpc_types_engine::JwtSecret::from_hex(JWT).expect("jwt");
    let url: url::Url = format!("http://127.0.0.1:{}", port(0, 2)).parse().expect("url");
    let transport = || HttpTransport::new(url.clone(), jwt, Duration::from_secs(8)).expect("transport");
    let (raw, layer) = (transport(), EngineApiClient::new(transport()));
    tokio::runtime::Runtime::new().expect("runtime").block_on(async {
        let mut blocks: Vec<(u64, B256)> = Vec::new();
        for call in &calls {
            let params = call["params"].as_array().expect("params").clone();
            let status = raw.call(call["method"].as_str().expect("method"), params).await.expect("newPayload");
            assert_eq!(status["status"], "VALID", "{status}");
            let text = |field: &str| call["params"][0][field].as_str().expect("a field").to_owned();
            let number = u64::from_str_radix(text("blockNumber").trim_start_matches("0x"), 16).expect("a number");
            blocks.push((number, text("blockHash").parse().expect("a hash")));
        }
        assert!(blocks.len() >= 3, "{blocks:?}");
        let mut by_hash = Vec::new();
        for (number, hash) in &blocks {
            by_hash.push((*number, layer.header_by_hash(*hash).await.expect("an answer").is_some()));
        }
        println!("executed, no head given: by hash {by_hash:?}");
        let last = blocks.iter().max().expect("a block").1;
        let state = serde_json::json!({ "headBlockHash": last, "safeBlockHash": B256::ZERO, "finalizedBlockHash": B256::ZERO });
        let status = raw.call("engine_forkchoiceUpdatedV3", vec![state, serde_json::Value::Null]).await.expect("forkchoice");
        println!("the head on the last one: {status}");
        let mut after = Vec::new();
        for (number, hash) in &blocks {
            after.push((*number, layer.header_by_hash(*hash).await.expect("an answer").is_some()));
        }
        println!("then: by hash {after:?}");
        assert!(after.iter().all(|(_, served)| *served), "{after:?}");
        assert!(by_hash.iter().all(|(_, served)| !served), "{by_hash:?}");
    });
}

#[test]
#[ignore = "starts four n42 nodes and four validators, some minutes"]
fn a_commit_that_only_the_journals_hold_is_carried_on_after_all_were_killed() {
    let mut nodes = Nodes::new();
    nodes.start("");
    let before = nodes.wait("commits", "v0", 180, |n| {
        let views: Option<Vec<u64>> = (0..MEMBERS).map(|m| n.record(m).map(|r| r.last_committed_qc.view)).collect();
        views.filter(|views| views.iter().all(|view| *view >= 4 && *view == views[0])).map(|views| views[0])
    });
    let ports = nodes.ports();
    println!("{ports} ports");
    assert!(ports <= 25, "{ports} ports");
    // Between two blocks: the next one is built on a head the layers have.
    std::thread::sleep(Duration::from_secs(1));
    nodes.heads.lock().expect("the heads").refuse_new = true;
    let mut last = None;
    let x = nodes.wait("a commit the layers do not make canonical", "v0", 60, |n| {
        let qcs: Option<Vec<_>> = (0..MEMBERS).map(|m| n.record(m).map(|r| r.last_committed_qc)).collect();
        let qc = qcs.filter(|qcs| qcs.iter().all(|qc| qc.view >= before && qc.block_hash == qcs[0].block_hash))?.swap_remove(0);
        // The first one after the last whose forkchoice the layers have.
        let below = *last.get_or_insert((qc.view, qc.block_hash));
        (qc.view > below.0).then_some((qc.view, qc.block_hash))
    });
    nodes.kill_all();
    let below = last.expect("a commit below");

    // From the disks: the certificate and the journalled block on every member,
    // the block in no layer, the commit below it in all.
    for member in 0..MEMBERS {
        let record = nodes.record(member).expect("a record");
        let journal = nodes.journal(member);
        let (number, _) = *journal.iter().find(|(_, hash)| *hash == x.1).expect("in the journal");
        let has = (nodes.layer_has(member, x.1), nodes.layer_has(member, below.1));
        println!("member {member}: commit of view {} on {number} {}, journal {:?}, the layer has it: {}, the commit of view {}: {}",
            record.last_committed_qc.view, x.1, journal.iter().map(|(at, _)| *at).collect::<Vec<_>>(), has.0, below.0, has.1);
        assert_eq!((record.last_committed_qc.view, record.last_committed_qc.block_hash), x, "member {member}");
        assert!(!has.0, "member {member}'s layer has the block");
        assert!(has.1, "member {member}'s layer lacks the commit below too");
    }
    println!("{} forkchoices refused; all killed", nodes.heads.lock().expect("the heads").refused);

    nodes.heads.lock().expect("the heads").refuse_new = false;
    let start = nodes.start("-again");
    let mut first = [None; MEMBERS];
    let above = nodes.wait("commits again", "v0-again", 400, |n| {
        for (member, first) in first.iter_mut().enumerate() {
            // By its own line: the record's watermark rises with a Timeout too,
            // and a leader's vote goes with its proposal.
            if first.is_none() && n.log(&format!("v{member}-again")).contains("sending vote to leader") {
                *first = Some(start.elapsed());
            }
        }
        let views: Option<Vec<u64>> = (0..MEMBERS).map(|m| n.record(m).map(|r| r.last_committed_qc.view)).collect();
        views.filter(|views| views.iter().all(|view| *view > x.0 + 2))
    });
    println!("commit of view {} was in the journals only; first vote after the start {first:?}; commits of {above:?} on all after {:?}", x.0, start.elapsed());
    for member in 0..MEMBERS {
        let log = nodes.log(&format!("v{member}-again"));
        for line in log.lines().filter(|line| line.contains("re-imported") || line.contains("sending vote to leader") || line.contains("wait on the committed head") || line.contains("view timed out")) {
            println!("v{member}: {}", &line[..line.len().min(220)]);
        }
        assert!(!nodes.consensus(member).join("safety-halt.json").exists(), "member {member} halted");
    }
}
