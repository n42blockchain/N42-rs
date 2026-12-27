// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Gossiped transactions into the pool, with real nodes: the `n42` binary
//! and `h2_validator`s on a Profile-1 genesis (short blocks, a small
//! committee pool, otherwise the draft genesis).
//!
//! It needs both binaries in the test's target directory (`N42_BIN`
//! overrides the first), so it is ignored by default:
//!
//! ```text
//! cargo build -p n42 && cargo build -p n42-h2-node --example h2_validator
//! cargo test -p n42-h2-node --test gossip_pool_door -- --ignored --nocapture --test-threads 1
//! ```
//!
//! The mixed fleet also needs the `n42` and `h2_validator` of an older build,
//! in the directory `N42_OLD_BINS`.
//!
//! Ports are the kernel's, or count up from `N42_TEST_PORT_BASE`. The nodes
//! and their directory (under the target directory) go on every exit path;
//! `N42_GATE_KEEP=1` keeps the directory.

use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::{Duration, Instant};

use alloy_consensus::{SignableTransaction as _, TxEip1559, TxEnvelope};
use alloy_eips::eip2718::Encodable2718 as _;
use alloy_primitives::{keccak256, Address, Bytes, TxKind, B256, U256};
use alloy_signer::SignerSync as _;
use alloy_signer_local::PrivateKeySigner;
use n42_h2_el_rpc::{transport::METHOD_NOT_FOUND, HttpTransport, JsonRpcTransport, TransportError};
use serde_json::{json, Value};

const JWT: &str = "4242424242424242424242424242424242424242424242424242424242424242";
const DOOR: &str = "n42Engine_addGossipedTransactions";
const GWEI: u128 = 1_000_000_000;

fn genesis_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../chainspec/res/genesis")
}

fn read_json(path: &Path) -> Value {
    serde_json::from_str(&std::fs::read_to_string(path).expect("a readable file")).expect("json")
}

fn profile_dir() -> PathBuf {
    let exe = std::env::current_exe().expect("test binary path");
    exe.ancestors().find(|dir| dir.join("examples").is_dir()).expect("target profile directory").to_path_buf()
}

fn port() -> u16 {
    static NEXT: AtomicU16 = AtomicU16::new(0);
    let Some(base) = std::env::var("N42_TEST_PORT_BASE").ok().and_then(|base| base.parse::<u16>().ok()) else {
        return TcpListener::bind("127.0.0.1:0").expect("bind").local_addr().expect("addr").port();
    };
    loop {
        let port = base + NEXT.fetch_add(1, Ordering::Relaxed);
        if TcpListener::bind(("127.0.0.1", port)).is_ok() {
            return port;
        }
    }
}

/// The nodes and their directory; both go when it is dropped.
struct Net {
    dir: PathBuf,
    genesis: PathBuf,
    children: Vec<(String, Child)>,
    peers: Vec<String>,
}

/// Which binaries a member runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Build {
    New,
    Old,
}

impl Build {
    fn old_bins() -> PathBuf {
        std::env::var_os("N42_OLD_BINS").map(PathBuf::from).expect("N42_OLD_BINS: the older build's n42 and h2_validator")
    }

    fn node(self) -> PathBuf {
        match self {
            Self::New => std::env::var_os("N42_BIN").map_or_else(|| profile_dir().join("n42"), PathBuf::from),
            Self::Old => Self::old_bins().join("n42"),
        }
    }

    fn validator(self) -> PathBuf {
        match self {
            Self::New => profile_dir().join("examples/h2_validator"),
            Self::Old => Self::old_bins().join("h2_validator"),
        }
    }
}

/// One execution layer's ports.
struct Node {
    auth: u16,
    http: u16,
    metrics: u16,
    /// Clients of the authenticated and of the public port.
    clients: [HttpTransport; 2],
}

impl Net {
    fn new(name: &str, genesis: PathBuf) -> Self {
        let dir = profile_dir().join(format!("{name}-{}", std::process::id()));
        std::fs::create_dir(&dir).expect("a new scratch directory");
        std::fs::write(dir.join("jwt.hex"), JWT).expect("jwt");
        Self { dir, genesis, children: Vec::new(), peers: Vec::new() }
    }

    /// The draft Profile-1 genesis with one-second blocks and a committee
    /// pool a debug build derives quickly.
    fn profile1(name: &str) -> Self {
        let mut genesis = read_json(&genesis_dir().join("n42_profile1_draft.json"));
        let hotstuff = &mut genesis["config"]["hotstuff"];
        hotstuff["blockIntervalMs"] = json!(1000);
        hotstuff["committeePool"]["poolSize"] = json!(4096);
        hotstuff["committeePool"]["committeeSize"] = json!(64);
        let (digest, _) = n42_qmdb_reth::profile1_digest::raw_genesis_config_digest(&genesis.to_string()).expect("digest");
        genesis["extraData"] = json!(digest);
        let mut net = Self::new(name, PathBuf::new());
        net.genesis = net.dir.join("genesis.json");
        std::fs::write(&net.genesis, genesis.to_string()).expect("genesis");
        net
    }

    fn spawn(&mut self, label: &str, mut command: Command) {
        let log = std::fs::File::create(self.dir.join(format!("{label}.log"))).expect("log file");
        // Profile 1 refuses a variable it does not know.
        for own in ["N42_BIN", "N42_OLD_BINS", "N42_GATE_KEEP", "N42_TEST_PORT_BASE"] {
            command.env_remove(own);
        }
        let child = command
            .stdout(log.try_clone().expect("log"))
            .stderr(log)
            .stdin(Stdio::null())
            .spawn()
            .unwrap_or_else(|err| panic!("{label}: {err}"));
        self.children.push((label.to_owned(), child));
    }

    fn log(&self, label: &str) -> String {
        std::fs::read_to_string(self.dir.join(format!("{label}.log"))).unwrap_or_default()
    }

    fn tails(&self) -> String {
        let tail = |label: &str| {
            let log = self.log(label);
            let lines: Vec<&str> = log.lines().collect();
            format!("---- {label} ----\n{}\n", lines[lines.len().saturating_sub(15)..].join("\n"))
        };
        self.children.iter().map(|(label, _)| tail(label)).collect()
    }

    /// Ends the last program, with SIGTERM (`stop`) or SIGKILL.
    async fn end_last(&mut self, stop: bool) {
        let (label, mut child) = self.children.pop().expect("a program");
        if stop {
            let sent = Command::new("kill").args(["-TERM", &child.id().to_string()]).status().expect("kill");
            assert!(sent.success());
        } else {
            child.kill().expect("killed");
        }
        let deadline = Instant::now() + Duration::from_secs(60);
        while child.try_wait().expect("its state").is_none() {
            if Instant::now() > deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("{label} did not end: {}", self.log(&label));
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    async fn until(&self, what: &str, secs: u64, mut ok: impl AsyncFnMut() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(secs);
        while !ok().await {
            assert!(Instant::now() < deadline, "timed out: {what}\n{}", self.tails());
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    async fn node(&mut self, label: &str, flags: &[&str]) -> Node {
        self.node_of(Build::New, label, flags).await
    }

    async fn node_of(&mut self, build: Build, label: &str, flags: &[&str]) -> Node {
        let n42 = build.node();
        assert!(n42.exists(), "{} is missing: cargo build -p n42", n42.display());
        let (auth, http) = (port(), port());
        let node = Node { auth, http, metrics: port(), clients: [auth, http].map(Node::transport) };
        let mut el = Command::new(n42);
        el.args(["node", "--chain"])
            .arg(&self.genesis)
            .arg("--datadir")
            .arg(self.dir.join(label))
            .args(["--authrpc.port", &node.auth.to_string(), "--authrpc.jwtsecret"])
            .arg(self.dir.join("jwt.hex"))
            .args(["--http", "--http.port", &node.http.to_string(), "--http.api", "eth,net,web3,txpool"])
            .args(["--metrics", &format!("127.0.0.1:{}", node.metrics)])
            .args(["--port", &port().to_string(), "--disable-discovery", "--ipcdisable"])
            .args(["--log.file.max-files", "0"])
            .args(flags)
            .env("RUST_LOG", "info,txpool=debug");
        self.spawn(label, el);
        let net = &*self;
        net.until("the execution layer's start", 120, async || net.log(label).contains("RPC auth server started")).await;
        node
    }

    /// Validator `index` on `node`, dialing the ones started before it.
    async fn validator(&mut self, index: usize, node: &Node) {
        self.validator_of(Build::New, index, node).await;
    }

    async fn validator_of(&mut self, build: Build, index: usize, node: &Node) {
        let keys = read_json(&genesis_dir().join("n42_devnet_validators.json"));
        let key = keys["validators"][index]["bls_secret_key"].as_str().expect("a dev key").to_owned();
        let key_file = self.dir.join(format!("bls-{index}.key"));
        std::fs::write(&key_file, key).expect("key file");
        std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(0o600)).expect("mode");
        let listen = port();
        let mut command = Command::new(build.validator());
        command
            .arg("--chain")
            .arg(&self.genesis)
            .args(["--index", &index.to_string(), "--bls-key-file"])
            .arg(key_file)
            .args(["--el", &format!("http://127.0.0.1:{}", node.auth)])
            .args(["--el-rpc", &format!("http://127.0.0.1:{}", node.http)])
            .arg("--jwt")
            .arg(self.dir.join("jwt.hex"))
            .args(["--listen", &format!("/ip4/127.0.0.1/tcp/{listen}"), "--propose", "--p2p.open", "--consensus.vote-floor", "0", "--datadir"])
            .arg(self.dir.join(format!("consensus-{index}")))
            .env("RUST_LOG", "info,n42=debug");
        for peer in &self.peers {
            command.args(["--peer", peer]);
        }
        let label = format!("v{index}");
        if build == Build::New {
            command.arg("--log.file").arg(self.dir.join(format!("{label}.log")));
        }
        self.spawn(&label, command);
        let net = &*self;
        let id = || {
            let log = net.log(&label);
            log.lines().find(|line| line.contains("node peer id")).and_then(|line| Some(line.split_whitespace().last()?.to_owned()))
        };
        net.until("the validator's peer id", 120, async || id().is_some()).await;
        let peer = format!("/ip4/127.0.0.1/tcp/{listen}/p2p/{}", id().expect("just seen"));
        self.peers.push(peer);
    }
}

impl Drop for Net {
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

impl Node {
    fn transport(port: u16) -> HttpTransport {
        let jwt = alloy_rpc_types_engine::JwtSecret::from_hex(JWT).expect("jwt");
        HttpTransport::new(format!("http://127.0.0.1:{port}").parse().expect("url"), jwt, Duration::from_secs(20)).expect("transport")
    }

    async fn rpc(&self, method: &str, params: Vec<Value>) -> Result<Value, TransportError> {
        self.clients[1].call(method, params).await
    }

    async fn gossip(&self, raw: &[Bytes]) -> Result<Vec<Option<String>>, TransportError> {
        let answer = self.clients[0].call(DOOR, vec![json!(raw)]).await?;
        Ok(serde_json::from_value(answer).expect("one answer per transaction"))
    }

    async fn transaction(&self, raw: &Bytes) -> Option<Value> {
        let found = self.rpc("eth_getTransactionByHash", vec![json!(keccak256(raw))]).await.ok()?;
        (!found.is_null()).then_some(found)
    }

    /// The block number and index of `raw`, once it is in a block.
    async fn place(&self, raw: &Bytes) -> Option<(u64, u64)> {
        let found = self.transaction(raw).await?;
        let number = |field: &str| u64::from_str_radix(found[field].as_str()?.trim_start_matches("0x"), 16).ok();
        Some((number("blockNumber")?, number("transactionIndex")?))
    }

    async fn height(&self) -> u64 {
        let head = self.rpc("eth_blockNumber", vec![]).await.unwrap_or_default();
        head.as_str().and_then(|hex| u64::from_str_radix(hex.trim_start_matches("0x"), 16).ok()).unwrap_or(0)
    }

    async fn metrics(&self) -> String {
        let url = format!("http://127.0.0.1:{}", self.metrics);
        reqwest::get(url).await.expect("metrics").text().await.expect("text")
    }
}

/// The genesis' funded account `index`: the public development mnemonic's.
fn account(index: usize) -> PrivateKeySigner {
    let key = [
        "ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80",
        "59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d",
        "5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a",
    ][index];
    PrivateKeySigner::from_bytes(&key.parse::<B256>().expect("hex")).expect("key")
}

fn transfer(from: &PrivateKeySigner, chain_id: u64, nonce: u64, max_fee: u128) -> Bytes {
    let tx = TxEip1559 {
        chain_id,
        nonce,
        gas_limit: 21_000,
        max_fee_per_gas: max_fee,
        max_priority_fee_per_gas: GWEI,
        // An account that exists: creating one costs more on Amsterdam.
        to: TxKind::Call(account(0).address()),
        value: U256::from(1u64),
        ..Default::default()
    };
    let signature = from.sign_hash_sync(&tx.signature_hash()).expect("signs");
    TxEnvelope::from(tx.into_signed(signature)).encoded_2718().into()
}

const fn no_method(err: &TransportError) -> bool {
    matches!(err, TransportError::Rpc(err) if err.code == METHOD_NOT_FOUND)
}

/// 21,000 gas at this fee cap: 2.1 ETH.
const OVER_THE_CAP: u128 = 100_000 * GWEI;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs the n42 binary: cargo build -p n42, then --ignored"]
async fn what_gossip_brings_is_built_and_the_rpc_keeps_its_cap() {
    let mut net = Net::profile1("gossip-door");
    let node = net.node("el", &[]).await;
    assert!(net.log("el").contains("--txpool.max-account-slots 1024"), "{}", net.tails());
    let chain = 1144;
    let (capped, many, over): (_, _, Address) = (account(0), account(1), account(2).address());

    // Before a block exists: over the cap by RPC is refused with the error.
    let raw = transfer(&capped, chain, 0, OVER_THE_CAP);
    let err = node.rpc("eth_sendRawTransaction", vec![json!(raw)]).await.expect_err("over the cap");
    assert!(err.to_string().contains("exceeds the configured cap"), "{err}");
    // The public port has no door for gossip.
    let err = node.rpc(DOOR, vec![json!([raw])]).await.expect_err("not on the public port");
    assert!(no_method(&err), "{err}");
    // By gossip it is taken; so are 100 of one sender, the later half first.
    assert_eq!(node.gossip(std::slice::from_ref(&raw)).await.expect("the door"), [None]);
    let row: Vec<Bytes> = (0..100).map(|nonce| transfer(&many, chain, nonce, 10 * GWEI)).collect();
    for half in [&row[50..], &row[..50]] {
        assert!(node.gossip(half).await.expect("the door").iter().all(Option::is_none));
    }
    // One sender's 1,025th is refused, with its line and its count.
    let full: Vec<Bytes> = (0..1_025).map(|nonce| transfer(&account(2), chain, nonce, 10 * GWEI)).collect();
    let answers = node.gossip(&full).await.expect("the door");
    assert!(answers[..1_024].iter().all(Option::is_none));
    assert_eq!(answers[1_024].as_deref(), Some("txpool is full"));
    let metrics = node.metrics().await;
    assert!(metrics.lines().any(|line| line == r#"reth_n42_txpool_gossip_refused_total{reason="sender_slots"} 1"#), "{metrics}");
    let log = net.log("el");
    let lines: Vec<&str> = log.lines().filter(|line| line.contains("gossiped transaction refused")).collect();
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(lines[0].contains("sender_slots") && lines[0].to_lowercase().contains(&format!("{over:#x}")), "{lines:?}");

    for index in 0..4 {
        net.validator(index, &node).await;
    }
    let all: Vec<&Bytes> = std::iter::once(&raw).chain(&row).chain(&full[..1_024]).collect();
    net.until("everything gossip brought in a block", 180, async || {
        for raw in &all {
            if node.place(raw).await.is_none() {
                return false;
            }
        }
        true
    })
    .await;
    for row in [&row[..], &full[..1_024]] {
        let mut places = Vec::new();
        for raw in row {
            places.push(node.place(raw).await.expect("in a block"));
        }
        assert!(places.is_sorted_by(|a, b| a < b), "in nonce order: {places:?}");
    }
    println!("built: {} transactions by height {}", all.len(), node.height().await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs the n42 binary: cargo build -p n42, then --ignored"]
async fn a_fee_over_the_cap_crosses_the_fleet() {
    // Two execution layers; the first one's operator lifted the RPC's cap.
    // What a user submits there reaches the second's pool by gossip alone.
    let mut net = Net::profile1("gossip-fleet");
    let first = net.node("el-a", &["--rpc.txfeecap", "0"]).await;
    let second = net.node("el-b", &[]).await;
    for index in 0..4 {
        net.validator(index, if index < 3 { &first } else { &second }).await;
    }
    net.until("four blocks on both", 120, async || first.height().await >= 4 && second.height().await >= 4).await;
    let sender = account(0);
    let row: Vec<Bytes> = (0..40).map(|nonce| transfer(&sender, 1144, nonce, OVER_THE_CAP)).collect();
    let err = second.rpc("eth_sendRawTransaction", vec![json!(row[0])]).await.expect_err("the second keeps its cap");
    assert!(err.to_string().contains("exceeds the configured cap"), "{err}");
    // Over ten blocks' time, so that every leader has some to build.
    for raw in &row {
        first.rpc("eth_sendRawTransaction", vec![json!(raw)]).await.expect("no cap at the first");
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
    net.until("all in a block on both", 120, async || {
        for node in [&first, &second] {
            for raw in &row {
                if node.place(raw).await.is_none() {
                    return false;
                }
            }
        }
        true
    })
    .await;
    // Validator 3 builds from the second pool only.
    let keys = read_json(&genesis_dir().join("n42_devnet_validators.json"));
    let address = keys["validators"][3]["address"].as_str().expect("address").to_lowercase();
    let mut built = 0;
    for raw in &row {
        let (number, _) = second.place(raw).await.expect("in a block");
        let block = second.rpc("eth_getBlockByNumber", vec![json!(format!("{number:#x}")), json!(false)]).await.expect("a block");
        built += usize::from(block["miner"].as_str().expect("miner").to_lowercase() == address);
    }
    assert!(built > 0, "validator 3 built none of them\n{}", net.tails());
    let handed = "gossiped transactions go to eth_sendRawTransaction";
    assert!((0..4).all(|index| !net.log(&format!("v{index}")).contains(handed)), "every validator found the door");
    println!("{built} of {} built from the second pool, height {}", row.len(), second.height().await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs the n42 binary: cargo build -p n42, then --ignored"]
async fn off_profile1_the_node_has_no_door_and_no_new_limits() {
    let mut net = Net::new("gossip-off", genesis_dir().join("n42_devnet.json"));
    let node = net.node("el", &[]).await;
    let raw = transfer(&account(0), 1143, 0, 10 * GWEI);
    let err = node.gossip(std::slice::from_ref(&raw)).await.expect_err("no door");
    assert!(no_method(&err), "{err}");
    assert!(!net.log("el").contains("pool defaults"), "{}", net.tails());
    // The fallback's door is the one it always was.
    node.rpc("eth_sendRawTransaction", vec![json!(raw)]).await.expect("the public port");
}

/// Members of two builds: validators 0 to 2 on one execution layer, validator
/// 3 on another. 200 transactions of one sender wait at the first and 200 of
/// another at the second while two validators run, too few for a block: what
/// is in the other pool by then came by gossip. Then the other two start, all
/// 400 end in blocks, and so do 400 more sent while blocks are built. Returns
/// how many of the first 200 of each side were in the other pool, by hash.
async fn mixed(name: &str, [many, layer, one]: [Build; 3], flags: &[&str]) -> [usize; 2] {
    let mut net = Net::profile1(name);
    let first = net.node_of(many, "el-a", flags).await;
    let second = net.node_of(layer, "el-b", flags).await;
    net.validator_of(many, 0, &first).await;
    net.validator_of(one, 3, &second).await;
    let nodes = [&first, &second];
    let rows: [Vec<Bytes>; 2] =
        [0, 1].map(|index| (0..400).map(|nonce| transfer(&account(index), 1144, nonce, 10 * GWEI)).collect());
    let in_mesh = |label: &str| net.log(label).matches("transaction_v2").count() > 0;
    net.until("the two in one mesh", 60, async || in_mesh("v0") && in_mesh("v3")).await;
    tokio::time::sleep(Duration::from_secs(3)).await;

    // The first nonce last: the other 199 wait for it, then all are announced.
    for nonce in (1..200).chain([0]) {
        for (node, row) in nodes.into_iter().zip(&rows) {
            node.rpc("eth_sendRawTransaction", vec![json!(row[nonce])]).await.expect("the public port takes it");
        }
    }
    let crossed = async || {
        let mut count = [0; 2];
        for (from, count) in count.iter_mut().enumerate() {
            for raw in &rows[from][..200] {
                *count += usize::from(nodes[1 - from].transaction(raw).await.is_some());
            }
        }
        count
    };
    // Until all are there, or nothing more has come for ten seconds.
    let (mut pools, mut since) = (crossed().await, Instant::now());
    while pools != [200, 200] && since.elapsed() < Duration::from_secs(10) {
        tokio::time::sleep(Duration::from_millis(500)).await;
        let now = crossed().await;
        if now != pools {
            (pools, since) = (now, Instant::now());
        }
    }
    assert_eq!([first.height().await, second.height().await], [0, 0], "no block yet");

    for index in [1, 2] {
        net.validator_of(many, index, &first).await;
    }
    let built = async |upto: usize| {
        for node in nodes {
            for raw in rows.iter().flat_map(|row| &row[..upto]) {
                if node.place(raw).await.is_none() {
                    return false;
                }
            }
        }
        true
    };
    net.until("the first 400 in blocks on both", 240, async || built(200).await).await;
    for nonce in 200..400 {
        for (node, row) in nodes.into_iter().zip(&rows) {
            node.rpc("eth_sendRawTransaction", vec![json!(row[nonce])]).await.expect("the public port takes it");
        }
    }
    net.until("all 800 in blocks on both", 120, async || built(400).await).await;

    let mut report = format!(
        "{name}: validators 0-2 and their layer {many:?}, validator 3 {one:?}, its layer {layer:?}, {}: in the other pool {} of 200 (first to second), {} of 200 (second to first); 800 of 800 in blocks on both\n",
        if flags.is_empty() { "no flags" } else { "the launcher's flags" }, pools[0], pools[1]
    );
    for (label, node) in ["el-a", "el-b"].into_iter().zip(nodes) {
        let metrics = node.metrics().await;
        for line in metrics.lines().filter(|line| line.starts_with("reth_n42_txpool_gossip_refused_total{")) {
            report += &format!("  {label} {line}\n");
        }
    }
    let older: Vec<usize> = (0..4)
        .filter(|index| net.log(&format!("v{index}")).contains("gossiped transactions go to eth_sendRawTransaction"))
        .collect();
    println!("{report}  fell back to the public port: validators {older:?}");
    pools
}

const LAUNCHER: [&str; 6] =
    ["--txpool.pending-max-count", "50000", "--txpool.queued-max-count", "50000", "--txpool.max-account-slots", "64"];

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs the n42 binaries of this build and, in N42_OLD_BINS, of an older one"]
async fn members_of_two_builds_lose_no_gossiped_transaction() {
    use Build::{New, Old};
    let fleets = [
        ("old-validator-new-layer", [Old, New, Old]),
        ("new-validator-old-layer", [Old, Old, New]),
        ("new-pair-among-old", [Old, New, New]),
        ("old-pair-among-new", [New, Old, Old]),
        ("all-new", [New, New, New]),
        ("all-old", [Old, Old, Old]),
    ];
    let mut crossed = Vec::new();
    for (name, builds) in fleets {
        crossed.push(mixed(name, builds, &[]).await);
    }
    // An operator's own 64 a sender is that operator's: there only the blocks count.
    let names = fleets.map(|(name, _)| format!("{name}-launcher"));
    for (name, (_, builds)) in names.iter().zip(fleets) {
        mixed(name, builds, &LAUNCHER).await;
    }
    assert!(crossed.iter().all(|crossed| *crossed == [200, 200]), "{crossed:?}");
}

/// What a user is told, byte for byte.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs the n42 binary: cargo build -p n42, then --ignored"]
async fn the_public_port_names_the_cap() {
    let mut net = Net::profile1("gossip-answer");
    let node = net.node("el", &[]).await;
    let raw = transfer(&account(0), 1144, 0, OVER_THE_CAP);
    let body = json!({"jsonrpc": "2.0", "id": 1, "method": "eth_sendRawTransaction", "params": [raw]}).to_string();
    let answer = reqwest::Client::new()
        .post(format!("http://127.0.0.1:{}", node.http))
        .header("content-type", "application/json")
        .body(body)
        .send()
        .await
        .expect("an answer");
    let status = answer.status();
    let text = answer.text().await.expect("text");
    println!("{status} {text}");
    let json: Value = serde_json::from_str(&text).expect("json");
    assert!(json["error"]["message"].as_str().is_some_and(|told| told.contains("exceeds the configured cap")), "{text}");
}

/// The execution layer is stopped, and later killed; nobody sends anything
/// again, and all of it is built.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs the n42 binary: cargo build -p n42, then --ignored"]
async fn gossiped_transactions_outlive_a_stop_and_a_kill() {
    let mut net = Net::profile1("gossip-restart");
    let chain = 1144;
    let row: Vec<Bytes> = (0..20).map(|nonce| transfer(&account(1), chain, nonce, 10 * GWEI)).collect();
    // Over the cap of the public port: they come back as gossip.
    let capped = transfer(&account(2), chain, 0, OVER_THE_CAP);
    let first: Vec<Bytes> = std::iter::once(capped).chain(row[..10].iter().cloned()).collect();
    let node = net.node("el", &[]).await;
    assert!(node.gossip(&first).await.expect("the door").iter().all(Option::is_none));
    net.end_last(true).await;

    let held = async |net: &Net, node: &Node, raw: &[Bytes]| {
        net.until("the transactions are back", 30, async || {
            for raw in raw {
                if node.transaction(raw).await.is_none() {
                    return false;
                }
            }
            true
        })
        .await;
    };
    let node = net.node("el", &[]).await;
    held(&net, &node, &first).await;

    // Without a stop: once the file has the new ones too.
    let file = net.dir.join("el").join("txpool-gossiped-backup.rlp");
    let size = || std::fs::metadata(&file).map_or(0, |meta| meta.len());
    let before = size();
    assert!(before > 0, "{}", file.display());
    assert!(node.gossip(&row[10..]).await.expect("the door").iter().all(Option::is_none));
    net.until("the file has the new ones", 90, async || size() > before).await;
    net.end_last(false).await;
    let node = net.node("el", &[]).await;
    let all: Vec<Bytes> = first.iter().chain(&row[10..]).cloned().collect();
    held(&net, &node, &all).await;

    for index in 0..4 {
        net.validator(index, &node).await;
    }
    net.until("all of it in a block", 120, async || {
        for raw in &all {
            if node.place(raw).await.is_none() {
                return false;
            }
        }
        true
    })
    .await;
}
