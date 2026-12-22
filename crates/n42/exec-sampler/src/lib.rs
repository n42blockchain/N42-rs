// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! An in-process CPU-time stack sampler for registered worker threads
//! (`N42_EXEC_SAMPLER=<hz>`, off by default).
//!
//! A thread opts in with [`register_current_thread`] (the build pool's start
//! handler does: the leader's batch execution and the follower's import run
//! there). With the knob off that call is one `OnceLock` read at thread start
//! and nothing else happens: no timer, no signal handler, no thread.
//!
//! With it on, each registered thread gets its own POSIX timer on its own CPU
//! clock (`CLOCK_THREAD_CPUTIME_ID`, `SIGEV_THREAD_ID`), so a sample is taken
//! every `1/hz` seconds of CPU *that thread* used: idle threads cost nothing,
//! and no other thread of the node is ever interrupted. The `SIGPROF` handler
//! walks the stack with the system unwinder (`.eh_frame`, no frame pointers
//! needed) into a per-thread single-producer ring; it allocates nothing and
//! takes no lock. A drainer thread (`n42-exec-sampler`) empties the rings
//! every 200 ms and every `N42_EXEC_SAMPLER_FLUSH_SECS` (5 by default) writes
//! the interval's stacks to `N42_EXEC_SAMPLER_DIR` (`./n42-exec-sampler` by
//! default) as `exec-<pid>-<seq>.raw`:
//!
//! ```text
//! # n42-exec-sampler v2
//! # pid 1234
//! # hz 499
//! # window_unix_ms 1766400000000 1766400005000
//! # stats threads 16 samples 9000 dropped 0 unmatched 0 truncated 0 handler_ns 41000000
//! # module 0 /path/to/n42
//! 17 34100000 0:1a2b3c;0:1a2000;0:19ff00
//! ```
//!
//! A stack line is `<samples> <cpu ns> <frame>;<frame>...`, leaf first; the
//! CPU ns are the thread's CPU time since its previous sample, summed (the
//! kernel checks CPU timers on its tick and folds expiries in between); a frame is
//! `<module>:<hex file offset>` (`?:<hex address>` outside any mapped file).
//! Frames after the first are return addresses. The files carry no symbols:
//! `scripts/exec-sampler-reduce.py` resolves them offline against the binary
//! (which must not be stripped), so the node never loads its debug info.

use std::{
    cell::UnsafeCell,
    collections::HashMap,
    io::Write as _,
    path::PathBuf,
    sync::{
        atomic::{AtomicU64, AtomicUsize, Ordering},
        Mutex, Once, OnceLock,
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

/// Frames kept per sample (the leaf first); deeper stacks are cut at the root
/// end and counted as truncated.
pub const DEPTH: usize = 96;
/// Samples a thread can hold between two drains (200 ms apart: ~200 at 999 Hz).
const RING: usize = 1024;
/// Handler frames skipped at most while looking for the interrupted frame.
const MAX_SKIP: usize = 32;

/// The sampler's settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    /// Samples per second of a thread's CPU time.
    pub hz: u32,
    /// Where the `.raw` files go.
    pub dir: PathBuf,
    /// How often a file is written.
    pub flush: Duration,
}

impl Config {
    /// `N42_EXEC_SAMPLER=<hz>` (unset, empty, `0`, `off` or unparsable: off;
    /// `1`/`on`: 499 Hz; capped at 1000, the kernel's tick),
    /// `N42_EXEC_SAMPLER_DIR`, `N42_EXEC_SAMPLER_FLUSH_SECS`.
    pub fn from_env() -> Option<Self> {
        Self::parse(
            std::env::var("N42_EXEC_SAMPLER").ok().as_deref(),
            std::env::var("N42_EXEC_SAMPLER_DIR").ok().as_deref(),
            std::env::var("N42_EXEC_SAMPLER_FLUSH_SECS").ok().as_deref(),
        )
    }

    /// [`Config::from_env`] on given values.
    pub fn parse(hz: Option<&str>, dir: Option<&str>, flush: Option<&str>) -> Option<Self> {
        let hz = match hz.map(str::trim)? {
            "1" | "on" => 499,
            v => v.parse::<u32>().ok().filter(|hz| *hz > 1)?.min(1000),
        };
        let dir = dir.map(str::trim).filter(|d| !d.is_empty()).map(PathBuf::from).unwrap_or_else(|| PathBuf::from("n42-exec-sampler"));
        let flush = flush.and_then(|v| v.trim().parse::<u64>().ok()).filter(|s| *s > 0).unwrap_or(5);
        Some(Self { hz, dir, flush: Duration::from_secs(flush) })
    }
}

#[derive(Clone, Copy)]
struct Slot {
    len: usize,
    /// This thread's CPU time since its previous sample (the sample's weight).
    cpu_ns: u64,
    ips: [usize; DEPTH],
}

/// One registered thread's ring: the signal handler (on that thread) is the
/// only producer, the drainer the only consumer.
struct ThreadBuf {
    head: AtomicUsize,
    tail: AtomicUsize,
    slots: Box<[UnsafeCell<Slot>]>,
    samples: AtomicU64,
    dropped: AtomicU64,
    unmatched: AtomicU64,
    truncated: AtomicU64,
    handler_ns: AtomicU64,
    /// The thread's CPU clock at its previous sample (handler only).
    last_cpu_ns: AtomicU64,
    /// The timer's period, the first sample's weight.
    period_ns: u64,
}

// SAFETY: a slot is written only by the producer between its read of `tail`
// and its release store of `head`, and read only by the consumer after an
// acquire load of `head` and before its release store of `tail`.
unsafe impl Sync for ThreadBuf {}

impl ThreadBuf {
    fn new(period_ns: u64) -> Self {
        let slots = (0..RING).map(|_| UnsafeCell::new(Slot { len: 0, cpu_ns: 0, ips: [0; DEPTH] })).collect();
        Self {
            head: AtomicUsize::new(0),
            tail: AtomicUsize::new(0),
            slots,
            samples: AtomicU64::new(0),
            dropped: AtomicU64::new(0),
            unmatched: AtomicU64::new(0),
            truncated: AtomicU64::new(0),
            handler_ns: AtomicU64::new(0),
            last_cpu_ns: AtomicU64::new(0),
            period_ns,
        }
    }

    /// Consumer side: every complete sample into `into`.
    fn drain(&self, into: &mut Stacks) {
        let head = self.head.load(Ordering::Acquire);
        let mut tail = self.tail.load(Ordering::Relaxed);
        while tail != head {
            // SAFETY: see `impl Sync`: this slot is published and not yet released.
            let slot = unsafe { &*self.slots[tail % RING].get() };
            let e = into.entry(slot.ips[..slot.len].into()).or_default();
            e.0 += 1;
            e.1 += slot.cpu_ns;
            tail = tail.wrapping_add(1);
        }
        self.tail.store(tail, Ordering::Release);
    }
}

/// Stacks (leaf first) to (samples, CPU ns).
type Stacks = HashMap<Box<[usize]>, (u64, u64)>;

struct Sampler {
    config: Config,
    threads: Mutex<Vec<&'static ThreadBuf>>,
    stacks: Mutex<Stacks>,
    seq: AtomicU64,
    /// Where the current window began (unix ms).
    window_start_ms: AtomicU64,
}

static SAMPLER: OnceLock<Option<Sampler>> = OnceLock::new();

fn sampler() -> Option<&'static Sampler> {
    SAMPLER.get_or_init(|| Config::from_env().map(Sampler::new)).as_ref()
}

/// Whether the sampler is on in this process.
pub fn enabled() -> bool {
    sampler().is_some()
}

/// Puts the calling thread under the sampler when `N42_EXEC_SAMPLER` is on;
/// does nothing otherwise. Meant for a pool's start handler. A thread that
/// cannot get a timer is logged and left unsampled.
pub fn register_current_thread() {
    if let Some(sampler) = sampler()
        && let Err(err) = sampler.register() {
            tracing::warn!(target: "n42::exec_sampler", %err, "this thread is not sampled");
        }
}

/// Starts the sampler with `config` instead of the environment (tests and
/// tools); `false` when it was already decided (by an earlier call or the
/// environment).
pub fn start_with(config: Config) -> bool {
    let mut set = false;
    SAMPLER.get_or_init(|| {
        set = true;
        Some(Sampler::new(config))
    });
    set
}

/// Drains the rings and writes a file now; the path written, if any.
pub fn flush_now() -> Option<PathBuf> {
    sampler().and_then(|s| s.flush().ok().flatten())
}

impl Sampler {
    fn new(config: Config) -> Self {
        Self {
            config,
            threads: Mutex::new(Vec::new()),
            stacks: Mutex::new(HashMap::new()),
            seq: AtomicU64::new(0),
            window_start_ms: AtomicU64::new(unix_ms()),
        }
    }

    fn register(&'static self) -> std::io::Result<()> {
        static INSTALL: Once = Once::new();
        static DRAINER: Once = Once::new();
        let mut install_err = None;
        INSTALL.call_once(|| install_err = install_handler().err());
        if let Some(err) = install_err {
            return Err(err);
        }
        let period = 1_000_000_000 / i64::from(self.config.hz.max(1));
        let buf: &'static ThreadBuf = Box::leak(Box::new(ThreadBuf::new(period as u64)));
        buf.last_cpu_ns.store(thread_cpu_ns(), Ordering::Relaxed);
        // SAFETY: plain libc calls on zeroed, fully initialised structs; the
        // timer's value points to a leaked buffer that lives forever.
        unsafe {
            let mut sev: libc::sigevent = std::mem::zeroed();
            sev.sigev_notify = libc::SIGEV_THREAD_ID;
            sev.sigev_signo = libc::SIGPROF;
            sev.sigev_value = libc::sigval { sival_ptr: buf as *const ThreadBuf as *mut libc::c_void };
            sev.sigev_notify_thread_id = libc::gettid();
            let mut timer: libc::timer_t = std::mem::zeroed();
            if libc::timer_create(libc::CLOCK_THREAD_CPUTIME_ID, &raw mut sev, &raw mut timer) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            let tick = libc::timespec { tv_sec: 0, tv_nsec: period };
            let spec = libc::itimerspec { it_interval: tick, it_value: tick };
            if libc::timer_settime(timer, 0, &raw const spec, std::ptr::null_mut()) != 0 {
                let err = std::io::Error::last_os_error();
                libc::timer_delete(timer);
                return Err(err);
            }
        }
        self.threads.lock().unwrap_or_else(|e| e.into_inner()).push(buf);
        DRAINER.call_once(|| {
            let spawned = std::thread::Builder::new().name("n42-exec-sampler".into()).spawn(move || self.drain_loop());
            match spawned {
                Ok(_) => tracing::info!(
                    target: "n42::exec_sampler",
                    hz = self.config.hz,
                    dir = %self.config.dir.display(),
                    flush_secs = self.config.flush.as_secs(),
                    "exec sampler on"
                ),
                Err(err) => tracing::error!(target: "n42::exec_sampler", %err, "no drainer thread; samples are dropped once the rings fill"),
            }
        });
        Ok(())
    }

    fn drain_all(&self) {
        let threads = self.threads.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let mut stacks = self.stacks.lock().unwrap_or_else(|e| e.into_inner());
        for buf in threads {
            buf.drain(&mut stacks);
        }
    }

    fn drain_loop(&self) {
        // Spawned from a build pool thread: leave the build set (a no-op
        // without `N42_CORE_LAYOUT=isolate`).
        n42_core_layout::background_thread();
        let mut last_flush = std::time::Instant::now();
        loop {
            std::thread::sleep(Duration::from_millis(200));
            self.drain_all();
            if last_flush.elapsed() >= self.config.flush {
                if let Err(err) = self.flush() {
                    tracing::warn!(target: "n42::exec_sampler", %err, "could not write a sample file");
                }
                last_flush = std::time::Instant::now();
            }
        }
    }

    /// Drains, then writes and clears the stacks gathered since the last file.
    fn flush(&self) -> std::io::Result<Option<PathBuf>> {
        let to_ms = unix_ms();
        let from_ms = self.window_start_ms.swap(to_ms, Ordering::Relaxed);
        self.drain_all();
        let stacks = std::mem::take(&mut *self.stacks.lock().unwrap_or_else(|e| e.into_inner()));
        let threads = self.threads.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let sum = |f: fn(&ThreadBuf) -> &AtomicU64| threads.iter().map(|b| f(b).load(Ordering::Relaxed)).sum::<u64>();
        let modules = Modules::read();
        std::fs::create_dir_all(&self.config.dir)?;
        let pid = std::process::id();
        let seq = self.seq.fetch_add(1, Ordering::Relaxed);
        let path = self.config.dir.join(format!("exec-{pid}-{seq:05}.raw"));
        let tmp = path.with_extension("raw.tmp");
        let mut out = std::io::BufWriter::new(std::fs::File::create(&tmp)?);
        writeln!(out, "# n42-exec-sampler v2")?;
        writeln!(out, "# pid {pid}")?;
        writeln!(out, "# hz {}", self.config.hz)?;
        writeln!(out, "# window_unix_ms {from_ms} {to_ms}")?;
        // Cumulative since start (the stacks below are this window's only).
        writeln!(
            out,
            "# stats threads {} samples {} dropped {} unmatched {} truncated {} handler_ns {}",
            threads.len(),
            sum(|b| &b.samples),
            sum(|b| &b.dropped),
            sum(|b| &b.unmatched),
            sum(|b| &b.truncated),
            sum(|b| &b.handler_ns),
        )?;
        for (i, m) in modules.paths.iter().enumerate() {
            writeln!(out, "# module {i} {m}")?;
        }
        let mut line = String::new();
        for (ips, (count, cpu_ns)) in &stacks {
            line.clear();
            for (i, ip) in ips.iter().enumerate() {
                if i > 0 {
                    line.push(';');
                }
                match modules.locate(*ip) {
                    Some((m, off)) => line.push_str(&format!("{m}:{off:x}")),
                    None => line.push_str(&format!("?:{ip:x}")),
                }
            }
            writeln!(out, "{count} {cpu_ns} {line}")?;
        }
        out.into_inner().map_err(|e| e.into_error())?.sync_all()?;
        std::fs::rename(&tmp, &path)?;
        Ok(Some(path))
    }
}

/// The executable mappings of this process (`/proc/self/maps`).
struct Modules {
    paths: Vec<String>,
    /// (start, end, file offset, module index), sorted by start.
    ranges: Vec<(usize, usize, usize, usize)>,
}

impl Modules {
    fn read() -> Self {
        let mut paths: Vec<String> = Vec::new();
        let mut ranges = Vec::new();
        let maps = std::fs::read_to_string("/proc/self/maps").unwrap_or_default();
        for l in maps.lines() {
            let mut f = l.split_whitespace();
            let (Some(range), Some(perms), Some(off), _, _, Some(path)) = (f.next(), f.next(), f.next(), f.next(), f.next(), f.next()) else {
                continue;
            };
            // Files, and the kernel's `[vdso]`.
            if !perms.contains('x') || !(path.starts_with('/') || path == "[vdso]") {
                continue;
            }
            let Some((s, e)) = range.split_once('-') else { continue };
            let (Ok(s), Ok(e), Ok(off)) = (usize::from_str_radix(s, 16), usize::from_str_radix(e, 16), usize::from_str_radix(off, 16)) else {
                continue;
            };
            let idx = paths.iter().position(|p| p == path).unwrap_or_else(|| {
                paths.push(path.to_string());
                paths.len() - 1
            });
            ranges.push((s, e, off, idx));
        }
        ranges.sort_unstable();
        Self { paths, ranges }
    }

    fn locate(&self, ip: usize) -> Option<(usize, usize)> {
        let i = self.ranges.partition_point(|r| r.0 <= ip).checked_sub(1)?;
        let (s, e, off, m) = self.ranges[i];
        (ip < e).then(|| (m, ip - s + off))
    }
}

fn unix_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

fn install_handler() -> std::io::Result<()> {
    // SAFETY: installs a handler that only touches the ring its timer names.
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = on_sigprof as *const () as usize;
        sa.sa_flags = libc::SA_SIGINFO | libc::SA_RESTART;
        libc::sigemptyset(&raw mut sa.sa_mask);
        if libc::sigaction(libc::SIGPROF, &raw const sa, std::ptr::null_mut()) != 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

fn thread_cpu_ns() -> u64 {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: async-signal-safe and writes only `ts`.
    unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &raw mut ts) };
    (ts.tv_sec as u64).wrapping_mul(1_000_000_000).wrapping_add(ts.tv_nsec as u64)
}

fn monotonic_ns() -> u64 {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: async-signal-safe (vDSO) and writes only `ts`.
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &raw mut ts) };
    (ts.tv_sec as u64).wrapping_mul(1_000_000_000).wrapping_add(ts.tv_nsec as u64)
}

/// The `SIGPROF` handler: one stack into the interrupted thread's ring.
/// No allocation, no lock; errno is preserved.
extern "C" fn on_sigprof(_sig: libc::c_int, info: *mut libc::siginfo_t, uctx: *mut libc::c_void) {
    // SAFETY: the kernel hands a valid siginfo and ucontext to an SA_SIGINFO
    // handler; a timer signal's value is the leaked `ThreadBuf` of the thread
    // it was created on (SIGEV_THREAD_ID), which is the thread running here.
    unsafe {
        let errno = *libc::__errno_location();
        if info.is_null() || uctx.is_null() || (*info).si_code != libc::SI_TIMER {
            return;
        }
        let buf = (*info).si_value().sival_ptr as *const ThreadBuf;
        if buf.is_null() {
            return;
        }
        let buf = &*buf;
        let t0 = monotonic_ns();
        #[cfg(target_arch = "x86_64")]
        let pc = (*(uctx as *const libc::ucontext_t)).uc_mcontext.gregs[libc::REG_RIP as usize] as usize;
        #[cfg(not(target_arch = "x86_64"))]
        let pc = 0usize;
        // The weight: CPU this thread used since its previous sample, so
        // timer expiries the kernel folded into one (tick granularity) are
        // not lost from the totals.
        let cpu = thread_cpu_ns();
        let last = buf.last_cpu_ns.swap(cpu, Ordering::Relaxed);
        let weight = if last == 0 || cpu < last { buf.period_ns } else { cpu - last };
        let head = buf.head.load(Ordering::Relaxed);
        if head.wrapping_sub(buf.tail.load(Ordering::Acquire)) >= RING {
            buf.dropped.fetch_add(1, Ordering::Relaxed);
        } else {
            let slot = &mut *buf.slots[head % RING].get();
            let (mut n, mut skipped, mut found, mut cut) = (0usize, 0usize, false, false);
            backtrace::trace_unsynchronized(|frame| {
                let ip = frame.ip() as usize;
                if ip == 0 {
                    return false;
                }
                if !found {
                    // The handler's own frames and the signal trampoline come
                    // first; the interrupted frame is the one at `pc`.
                    if ip == pc {
                        found = true;
                    } else {
                        skipped += 1;
                        return skipped < MAX_SKIP;
                    }
                }
                if n == DEPTH {
                    cut = true;
                    return false;
                }
                slot.ips[n] = ip;
                n += 1;
                true
            });
            if !found {
                // The leaf alone, rather than a stack of the handler's frames.
                slot.ips[0] = pc;
                n = 1;
                buf.unmatched.fetch_add(1, Ordering::Relaxed);
            }
            if cut {
                buf.truncated.fetch_add(1, Ordering::Relaxed);
            }
            slot.len = n;
            slot.cpu_ns = weight;
            buf.head.store(head.wrapping_add(1), Ordering::Release);
            buf.samples.fetch_add(1, Ordering::Relaxed);
        }
        buf.handler_ns.fetch_add(monotonic_ns().wrapping_sub(t0), Ordering::Relaxed);
        *libc::__errno_location() = errno;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_the_knob() {
        assert_eq!(Config::parse(None, None, None), None);
        assert_eq!(Config::parse(Some("0"), None, None), None);
        assert_eq!(Config::parse(Some("off"), None, None), None);
        assert_eq!(Config::parse(Some(""), None, None), None);
        let on = Config::parse(Some("on"), Some("/x"), Some("7")).unwrap();
        assert_eq!((on.hz, on.dir, on.flush), (499, PathBuf::from("/x"), Duration::from_secs(7)));
        assert_eq!(Config::parse(Some("5000"), None, None).unwrap().hz, 1000);
        assert_eq!(Config::parse(Some("199"), None, Some("0")).unwrap().flush, Duration::from_secs(5));
    }

    #[inline(never)]
    fn burn(ms: u64) -> u64 {
        let until = std::time::Instant::now() + Duration::from_millis(ms);
        let mut x = 0u64;
        while std::time::Instant::now() < until {
            for i in 0..1000u64 {
                x = std::hint::black_box(x.wrapping_mul(6364136223846793005).wrapping_add(i));
            }
        }
        x
    }

    #[test]
    fn samples_a_registered_thread_only() {
        let dir = std::env::temp_dir().join(format!("n42-exec-sampler-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(start_with(Config { hz: 999, dir: dir.clone(), flush: Duration::from_secs(3600) }));
        // An unregistered busy thread is never interrupted.
        let other = std::thread::spawn(|| burn(300));
        let sampled = std::thread::spawn(|| {
            register_current_thread();
            burn(400)
        });
        sampled.join().unwrap();
        other.join().unwrap();
        let path = flush_now().expect("a file");
        let text = std::fs::read_to_string(&path).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        let stats = text.lines().find(|l| l.starts_with("# stats")).unwrap();
        let field = |k: &str| -> u64 {
            let v: Vec<&str> = stats.split_whitespace().collect();
            v[v.iter().position(|w| *w == k).unwrap() + 1].parse().unwrap()
        };
        assert_eq!(field("threads"), 1);
        let samples = field("samples");
        // ~400 expected at 999 Hz over 400 ms of CPU; tick granularity and a
        // loaded box leave a wide margin.
        assert!(samples >= 40, "{samples} samples\n{text}");
        assert_eq!(field("dropped"), 0);
        let counted: u64 = text.lines().filter(|l| !l.starts_with('#')).map(|l| l.split(' ').next().unwrap().parse::<u64>().unwrap()).sum();
        let cpu_ns: u64 = text.lines().filter(|l| !l.starts_with('#')).map(|l| l.split(' ').nth(1).unwrap().parse::<u64>().unwrap()).sum();
        // ~400 ms of CPU were spent under the timer.
        assert!((200_000_000..2_000_000_000).contains(&cpu_ns), "{cpu_ns} ns\n{text}");
        assert_eq!(counted, samples);
        // The interrupted frame was found (stacks deeper than the leaf).
        assert!(field("unmatched") * 10 <= samples, "{text}");
        assert!(text.lines().any(|l| !l.starts_with('#') && l.contains(';')), "{text}");
        assert!(text.contains("# module 0 /"), "{text}");
    }
}
