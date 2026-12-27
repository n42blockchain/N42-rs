// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! One consensus directory, one validator process: the `h2_validator` binary
//! started twice on one directory, with other ports. The keys are the
//! repository's public development keys, and the execution layer is a socket
//! that never answers, so nothing is signed.

use std::collections::BTreeMap;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

fn repo() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../..")
}

/// `h2_validator` beside this test, built from the sources as they are now.
/// `cargo test -p n42-h2-node` builds it, `--test journal_lock` alone does not:
/// then a missing or an older one ends the test.
fn binary() -> PathBuf {
    const BUILD: &str = "build it first, with this profile: cargo build -p n42-h2-node --example h2_validator";
    let test = std::env::current_exe().expect("this test");
    let binary = test.ancestors().map(|dir| dir.join("examples/h2_validator")).find(|binary| binary.exists());
    let binary = binary.unwrap_or_else(|| panic!("no h2_validator above {}; {BUILD}", test.display()));
    let written = |path: &Path| path.metadata().and_then(|meta| meta.modified());
    let built = written(&binary).unwrap_or_else(|err| panic!("{}: {err}; {BUILD}", binary.display()));
    // Cargo's list of what it was built from, a space in a path escaped.
    let list = std::fs::read_to_string(binary.with_extension("d")).unwrap_or_else(|err| panic!("its sources: {err}; {BUILD}"));
    let (_, sources) = list.split_once(": ").expect("<binary>: <sources>");
    let sources: Vec<_> = sources.trim().replace("\\ ", "\0").split(' ').map(|path| PathBuf::from(path.replace('\0', " "))).collect();
    assert!(sources.iter().any(|path| path.ends_with("h2-consensus/src/dir_lock.rs")), "not its sources: {list}; {BUILD}");
    for source in sources {
        assert!(written(&source).is_ok_and(|at| at <= built), "{} is newer than {}; {BUILD}", source.display(), binary.display());
    }
    binary
}

fn key() -> String {
    let path = repo().join("crates/chainspec/res/genesis/n42_devnet_validators.json");
    let file: serde_json::Value = serde_json::from_slice(&std::fs::read(path).expect("read")).expect("json");
    file["validators"][0]["bls_secret_key"].as_str().expect("a key").to_owned()
}

/// A validator on `work`/consensus; killed on drop.
struct Validator {
    child: Child,
    log: PathBuf,
}

impl Validator {
    fn start(work: &Path, name: &str, el: &TcpListener) -> Self {
        Self::start_at(work, name, el, 0)
    }

    fn start_at(work: &Path, name: &str, el: &TcpListener, port: u16) -> Self {
        let log = work.join(format!("{name}.log"));
        let out = std::fs::File::create(&log).expect("a log");
        let jwt = work.join("jwt.hex");
        std::fs::write(&jwt, "42".repeat(32)).expect("jwt");
        let child = Command::new(binary())
            .arg("--chain")
            .arg(repo().join("crates/chainspec/res/genesis/n42_devnet.json"))
            .args(["--index", "0", "--bls-key", &key(), "--consensus.vote-floor", "0"])
            .args(["--listen", &format!("/ip4/127.0.0.1/tcp/{port}"), "--el", &format!("http://{}", el.local_addr().expect("bound"))])
            .arg("--jwt")
            .arg(&jwt)
            .arg("--datadir")
            .arg(work.join("consensus"))
            .stdin(Stdio::null())
            .stdout(out.try_clone().expect("log"))
            .stderr(out)
            .spawn()
            .expect("cargo builds the example");
        Self { child, log }
    }

    fn text(&self) -> String {
        std::fs::read_to_string(&self.log).unwrap_or_default()
    }

    /// Waits until it is past the opening of its directory, or for its exit
    /// code.
    fn journal_open(&mut self) -> Result<(), Option<i32>> {
        let end = Instant::now() + Duration::from_secs(30);
        loop {
            if self.text().contains("node peer id : ") {
                return Ok(());
            }
            if let Some(status) = self.child.try_wait().expect("a child") {
                return Err(status.code());
            }
            assert!(Instant::now() < end, "neither open nor ended: {}", self.text());
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

impl Drop for Validator {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Every file below `dir`: its bytes and when it was written.
fn files(dir: &Path) -> BTreeMap<PathBuf, (Vec<u8>, std::time::SystemTime)> {
    let mut out = BTreeMap::new();
    for entry in std::fs::read_dir(dir).expect("read") {
        let path = entry.expect("an entry").path();
        if path.is_dir() {
            out.extend(files(&path));
        } else {
            let at = path.metadata().and_then(|meta| meta.modified()).expect("a time");
            out.insert(path.clone(), (std::fs::read(&path).expect("bytes"), at));
        }
    }
    out
}

/// The second process is refused and changes nothing; once the first one is
/// killed the directory starts again.
#[test]
fn a_second_validator_on_one_directory_is_refused() {
    let work = tempfile::tempdir().expect("a dir");
    let el = TcpListener::bind("127.0.0.1:0").expect("a port");
    let mut first = Validator::start(work.path(), "first", &el);
    first.journal_open().unwrap_or_else(|code| panic!("the first start ended with {code:?}: {}", first.text()));

    let dir = work.path().join("consensus");
    let before = files(&dir);
    for name in ["second", "third"] {
        let mut other = Validator::start(work.path(), name, &el);
        assert_eq!(other.journal_open(), Err(Some(1)), "a second process on one journal: {}", other.text());
        let text = other.text();
        assert!(text.contains(&dir.display().to_string()), "names the directory: {text}");
        assert!(text.contains(&format!("in use (last holder: process {});", first.child.id())), "names the holder: {text}");
        assert_eq!(files(&dir), before, "nothing written");
    }

    // The lock file replaced by another one, then deleted.
    let lock = dir.join("consensus.lock");
    for name in ["file replaced", "file deleted"] {
        assert!(lock.exists(), "{name}: there until now");
        if name == "file replaced" {
            let copy = work.path().join("copy");
            std::fs::write(&copy, "7\n").expect("written");
            std::fs::rename(&copy, &lock).expect("replaced");
        } else {
            std::fs::remove_file(&lock).expect("deleted");
        }
        let before = files(&dir);
        let mut other = Validator::start(work.path(), name, &el);
        assert_eq!(other.journal_open(), Err(Some(1)), "{name}: {}", other.text());
        assert!(other.text().contains("is in use (last holder"), "{name}: {}", other.text());
        assert_eq!(files(&dir), before, "{name}: nothing written");
    }
    assert!(first.child.try_wait().expect("a child").is_none(), "the first one goes on");

    // SIGKILL: no lock is left behind.
    first.child.kill().expect("killed");
    first.child.wait().expect("ended");
    let mut next = Validator::start(work.path(), "next", &el);
    next.journal_open().unwrap_or_else(|code| panic!("after the kill: {code:?}: {}", next.text()));
}

/// The directory comes before all else that a start leaves behind or takes:
/// one that holds nothing but its lock stays so, and a port in use is not
/// even tried.
#[test]
fn a_refused_start_makes_no_network_key_and_asks_for_no_port() {
    let work = tempfile::tempdir().expect("a dir");
    let el = TcpListener::bind("127.0.0.1:0").expect("a port");
    let taken = TcpListener::bind("127.0.0.1:0").expect("a port");
    let dir = work.path().join("consensus");
    std::fs::create_dir(&dir).expect("a dir");
    let _held = n42_h2_consensus::dir_lock::DirLock::take(&dir).expect("free");
    let before = files(&dir);
    let mut other = Validator::start_at(work.path(), "other", &el, taken.local_addr().expect("bound").port());
    assert_eq!(other.journal_open(), Err(Some(1)), "{}", other.text());
    assert!(other.text().contains("is in use (last holder"), "{}", other.text());
    assert_eq!(files(&dir), before, "nothing but the lock");
}

/// An execution layer at height 0 that answers every other call on `el` with
/// an empty result.
fn answer(el: TcpListener) {
    use std::io::{BufRead, BufReader, Read, Write};
    let serve = |mut stream: std::net::TcpStream| -> std::io::Result<()> {
        let mut calls = BufReader::new(stream.try_clone()?);
        loop {
            let (mut line, mut length) = (String::new(), 0);
            while calls.read_line(&mut line)? > 0 && !line.trim().is_empty() {
                if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    length = value.trim().parse().unwrap_or(0);
                }
                line.clear();
            }
            if length == 0 {
                return Ok(());
            }
            let mut body = vec![0; length];
            calls.read_exact(&mut body)?;
            let call: serde_json::Value = serde_json::from_slice(&body)?;
            let result = match call["method"].as_str() {
                Some("eth_blockNumber") => "0x0".into(),
                Some("eth_getBlockByNumber") if call["params"][0] == "0x0" => serde_json::to_value(n42_h2_el_rpc::engine::RpcBlock::default())?,
                _ => serde_json::Value::Null,
            };
            let said = serde_json::json!({ "jsonrpc": "2.0", "id": call["id"], "result": result }).to_string();
            write!(stream, "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{said}", said.len())?;
        }
    };
    std::thread::spawn(move || {
        for stream in el.incoming().flatten() {
            std::thread::spawn(move || serve(stream));
        }
    });
}

/// A directory that cannot keep a halt file ends the start with exit code 5
/// before anything is written: the files stay byte for byte, but for the lock
/// file's line with its last holder. In a new directory and in one with a floor.
#[test]
fn a_start_that_cannot_keep_a_halt_file_changes_nothing() {
    for used in [false, true] {
        let work = tempfile::tempdir().expect("a dir");
        let el = TcpListener::bind("127.0.0.1:0").expect("a port");
        let dir = work.path().join("consensus");
        std::fs::create_dir(&dir).expect("a dir");
        if used {
            let store = n42_h2_node::ConsensusStore::open(&dir).expect("open");
            store.floor_start(Some(7), n42_h2_node::start_rules::ElHead::GENESIS).expect("a floor");
        }
        // The probe is renamed to this place.
        let in_the_way = dir.join("safety-halt.json.probe");
        std::fs::create_dir(&in_the_way).expect("a directory in the way");
        let all_but_the_lock = || {
            let mut all = files(&dir);
            all.remove(&dir.join("consensus.lock"));
            all
        };
        let before = all_but_the_lock();
        assert_eq!(before.is_empty(), !used);
        let mut validator = Validator::start(work.path(), "refused", &el);
        answer(el);
        let end = Instant::now() + Duration::from_secs(30);
        let status = loop {
            if let Some(status) = validator.child.try_wait().expect("a child") {
                break status;
            }
            assert!(Instant::now() < end, "it runs: {}", validator.text());
            std::thread::sleep(Duration::from_millis(20));
        };
        let text = validator.text();
        assert_eq!(status.code(), Some(5), "{text}");
        assert!(text.contains("FATAL safety halt: cannot persist"), "{text}");
        assert_eq!(all_but_the_lock(), before, "used: {used}");
        assert!(in_the_way.is_dir());
    }
}

/// A halt file that cannot be read ends the start with exit code 5 before
/// the loop runs, and neither file is written.
#[test]
fn a_start_with_an_unread_halt_file_ends_before_it_runs() {
    let work = tempfile::tempdir().expect("a dir");
    let el = TcpListener::bind("127.0.0.1:0").expect("a port");
    let halt = work.path().join("consensus/safety-halt.json");
    // The read of a directory fails.
    std::fs::create_dir_all(&halt).expect("in its place");
    let mut validator = Validator::start(work.path(), "refused", &el);
    answer(el);
    let end = Instant::now() + Duration::from_secs(30);
    let status = loop {
        if let Some(status) = validator.child.try_wait().expect("a child") {
            break status;
        }
        assert!(Instant::now() < end, "it runs: {}", validator.text());
        std::thread::sleep(Duration::from_millis(20));
    };
    let text = validator.text();
    assert_eq!(status.code(), Some(5), "{text}");
    assert!(text.contains("FATAL safety_halt_not_read"), "{text}");
    assert!(!text.contains("running…"), "{text}");
    assert!(halt.is_dir() && !work.path().join("consensus/fork-evidence.json").exists(), "nothing is written");
}
