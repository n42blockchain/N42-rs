// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Scale check of the CP1 streaming paths on a real-size portable snapshot.
//!
//! ```text
//! cp1_scale_import verify <file> <chain id> <genesis hash>
//! cp1_scale_import import <file> <chain id> <genesis hash> <scratch dir>
//! ```
//!
//! `verify` runs `verify_portable_stream`; `import` runs
//! `import_portable_stream` with an entry file under `<scratch dir>` (which
//! must not exist yet), reports what it wrote and removes the entry files.
//! A sampler thread records the peak anonymous and file-backed RSS from
//! `/proc/self/status`, so the mapped entry log is told apart from the heap.

use std::{
    fs::File,
    io::BufReader,
    path::Path,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};

use n42_twig_core::qmdb_compat::{import_portable_stream, remove_entry_files, verify_portable_stream};

fn usage() -> ! {
    eprintln!("usage: cp1_scale_import verify|import <file> <chain id> <genesis hash> [scratch dir]");
    std::process::exit(2)
}

fn parse_hash(text: &str) -> Option<[u8; 32]> {
    let text = text.strip_prefix("0x").unwrap_or(text);
    if text.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(text.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(out)
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::from("0x");
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// `(RssAnon, RssFile, VmHWM)` in KiB.
fn rss_kib() -> (u64, u64, u64) {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let field = |name: &str| {
        status
            .lines()
            .find_map(|l| l.strip_prefix(name))
            .and_then(|rest| rest.split_whitespace().next()?.parse().ok())
            .unwrap_or(0)
    };
    (field("RssAnon:"), field("RssFile:"), field("VmHWM:"))
}

struct Sampler {
    stop: Arc<AtomicBool>,
    anon: Arc<AtomicU64>,
    file: Arc<AtomicU64>,
    handle: std::thread::JoinHandle<()>,
}

impl Sampler {
    fn start() -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let anon = Arc::new(AtomicU64::new(0));
        let file = Arc::new(AtomicU64::new(0));
        let (s, a, f) = (stop.clone(), anon.clone(), file.clone());
        let handle = std::thread::spawn(move || {
            while !s.load(Ordering::Relaxed) {
                let (ra, rf, _) = rss_kib();
                a.fetch_max(ra, Ordering::Relaxed);
                f.fetch_max(rf, Ordering::Relaxed);
                std::thread::sleep(Duration::from_millis(100));
            }
        });
        Self { stop, anon, file, handle }
    }

    fn finish(self) {
        self.stop.store(true, Ordering::Relaxed);
        let _ = self.handle.join();
        let (_, _, hwm) = rss_kib();
        println!(
            "memory      : peak RssAnon {} MiB, peak RssFile {} MiB, VmHWM {} MiB",
            self.anon.load(Ordering::Relaxed) / 1024,
            self.file.load(Ordering::Relaxed) / 1024,
            hwm / 1024
        );
    }
}

fn disk_kib(path: &Path) -> u64 {
    use std::os::unix::fs::MetadataExt;
    let mut total = 0;
    if let Ok(dir) = std::fs::read_dir(path) {
        for entry in dir.flatten() {
            if let Ok(meta) = entry.metadata() {
                println!("entry file  : {} {} bytes, {} KiB on disk", entry.path().display(), meta.len(), meta.blocks() / 2);
                total += meta.blocks() / 2;
            }
        }
    }
    total
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 5 {
        usage();
    }
    let path = Path::new(&args[2]);
    let chain_id: u64 = args[3].parse().unwrap_or_else(|_| usage());
    let genesis = parse_hash(&args[4]).unwrap_or_else(|| usage());
    let open = || BufReader::with_capacity(8 << 20, File::open(path).expect("open snapshot"));

    let sampler = Sampler::start();
    let started = Instant::now();
    match args[1].as_str() {
        "verify" => {
            let v = verify_portable_stream(open(), chain_id, &genesis).expect("verify");
            println!("wall        : {:.1} s", started.elapsed().as_secs_f64());
            println!("format      : {:?}", v.format);
            println!("chain id    : {}", v.chain_id);
            println!("genesis     : {}", hex(&v.genesis_hash));
            println!("block       : {} {}", v.block_number, hex(&v.block_hash));
            println!("root        : {} (recomputed, equal to the header's)", hex(&v.root));
            println!("next slot   : {}", v.next_slot);
            println!("live        : {}", v.live_count);
            println!("tombstones  : {} (kind 2 + kind 3 records)", v.tombstones);
        }
        "import" => {
            let dir = Path::new(args.get(5).unwrap_or_else(|| usage()));
            std::fs::create_dir(dir).expect("scratch dir must not exist yet");
            let entry_file = dir.join("entries.log");
            let mut live_bytes = 0u64;
            let imported = import_portable_stream(open(), chain_id, &genesis, Some(&entry_file), |_, value| {
                live_bytes += value.len() as u64
            })
            .expect("import");
            println!("wall        : {:.1} s", started.elapsed().as_secs_f64());
            let v = &imported.verification;
            let s = &imported.stats;
            println!("format      : {:?}", v.format);
            println!("chain id    : {}", v.chain_id);
            println!("genesis     : {}", hex(&v.genesis_hash));
            println!("block       : {} {}", v.block_number, hex(&v.block_hash));
            println!("root        : {} (header)", hex(&v.root));
            println!("tree root   : {} (built tree)", hex(&imported.tree.root()));
            println!("next slot   : {}", v.next_slot);
            println!("live        : {} ({} value bytes)", v.live_count, live_bytes);
            println!("tombstones  : {}", v.tombstones);
            println!("kind 3      : {} (hollow twigs)", s.dead_twigs);
            println!("kind 2      : {}", v.tombstones - s.dead_twigs);
            println!("twigs       : {}", s.twigs);
            println!("peak twigs  : {} with nodes, peak record {} bytes", s.peak_twigs_with_nodes, s.peak_record_bytes);
            drop(imported);
            println!("entry disk  : {} MiB", disk_kib(dir) / 1024);
            remove_entry_files(&entry_file).expect("remove entry files");
        }
        _ => usage(),
    }
    sampler.finish();
}
