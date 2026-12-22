#!/usr/bin/env python3
# Copyright (c) 2017-2025 N42 Contributors
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Reduce n42-exec-sampler files (N42_EXEC_SAMPLER) to top-N self and inclusive costs.

Usage:
  exec-sampler-reduce.py [options] FILE_OR_DIR...

Each input is an exec-<pid>-<seq>.raw file or a directory of them. Frames are
module-relative file offsets; they are resolved here with addr2line (inline
frames included), against the module paths in the files or --bin. The binary
must not be stripped (build with CARGO_PROFILE_RELEASE_STRIP=none
CARGO_PROFILE_RELEASE_DEBUG=line-tables-only, or --profile profiling).

Options:
  --top N            rows per table (default 25)
  --from MS --to MS  keep files whose window lies inside [MS, MS] (unix ms)
  --pid PID          keep one process's files only
  --bin PATH         resolve module 0 (the executable) against PATH
  --under REGEX      keep samples with a frame matching REGEX (e.g. execute_batches)
  --not-under REGEX  drop samples with a frame matching REGEX (e.g. import_block: the leader's side only)
  --folded OUT       also write symbolised folded stacks (root first, weight = CPU us) for flamegraph.pl
  --addr2line PATH   addr2line to use (default: addr2line)
  --no-inline        one function per address (outermost), no inline expansion
"""
import argparse
import bisect
import collections
import os
import re
import subprocess
import sys


def parse_args():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("inputs", nargs="+")
    p.add_argument("--top", type=int, default=25)
    p.add_argument("--from", dest="t_from", type=int)
    p.add_argument("--to", dest="t_to", type=int)
    p.add_argument("--pid", type=int)
    p.add_argument("--bin")
    p.add_argument("--under")
    p.add_argument("--not-under")
    p.add_argument("--folded")
    p.add_argument("--addr2line", default="addr2line")
    p.add_argument("--no-inline", action="store_true")
    return p.parse_args()


def files_of(inputs):
    out = []
    for i in inputs:
        if os.path.isdir(i):
            out += [os.path.join(i, f) for f in sorted(os.listdir(i)) if f.endswith(".raw")]
        else:
            out.append(i)
    return out


def load(args):
    """(stacks, meta): stacks maps a tuple of (module path, offset, is_leaf) to [samples, cpu ns]."""
    stacks = collections.defaultdict(lambda: [0, 0])
    meta = {"files": 0, "windows": [], "stats": {}, "hz": set()}
    for path in files_of(args.inputs):
        modules, header, body = {}, {}, []
        with open(path) as f:
            for line in f:
                if line.startswith("# module "):
                    _, _, i, m = line.rstrip("\n").split(" ", 3)
                    modules[i] = m
                elif line.startswith("# "):
                    k, _, v = line[2:].rstrip("\n").partition(" ")
                    header[k] = v
                elif line.strip():
                    body.append(line)
        pid = int(header.get("pid", "0"))
        w = [int(x) for x in header.get("window_unix_ms", "0 0").split()]
        if args.pid is not None and pid != args.pid:
            continue
        if args.t_from is not None and w[0] < args.t_from:
            continue
        if args.t_to is not None and w[1] > args.t_to:
            continue
        meta["files"] += 1
        meta["windows"].append(w)
        meta["hz"].add(header.get("hz"))
        if "stats" in header:
            s = header["stats"].split()
            st = dict(zip(s[0::2], (int(x) for x in s[1::2])))
            # Cumulative per process: keep the latest file's.
            prev = meta["stats"].get(pid)
            if prev is None or st["samples"] >= prev["samples"]:
                meta["stats"][pid] = st
        for line in body:
            count, cpu_ns, frames = line.rstrip("\n").split(" ", 2)
            key = []
            for i, fr in enumerate(frames.split(";")):
                m, _, off = fr.partition(":")
                mod = "?" if m == "?" else modules.get(m, "?")
                if mod != "?" and m == "0" and args.bin:
                    mod = args.bin
                key.append((mod, int(off, 16), i == 0))
            e = stacks[tuple(key)]
            e[0] += int(count)
            e[1] += int(cpu_ns)
    return stacks, meta


def load_segments(path):
    """LOAD segments of an ELF: [(p_offset, p_vaddr, p_filesz)] (to turn file offsets into addresses)."""
    out = subprocess.run(["readelf", "-lW", path], capture_output=True, text=True).stdout
    segs = []
    for l in out.splitlines():
        f = l.split()
        if f and f[0] == "LOAD":
            segs.append((int(f[1], 16), int(f[2], 16), int(f[4], 16)))
    return segs


def symbolize(stacks, args):
    """{(module, offset, is_leaf): [function, ...] innermost first}."""
    by_mod = collections.defaultdict(set)
    for key in stacks:
        for fr in key:
            by_mod[fr[0]].add(fr)
    names = {}
    for mod, frames in by_mod.items():
        if mod == "?" or not mod.startswith("/") or not os.path.exists(mod):
            for fr in frames:
                names[fr] = ["[%s+0x%x]" % (os.path.basename(mod), fr[1])]
            continue
        segs = load_segments(mod)
        frames = sorted(frames)
        addrs = []
        for _, off, leaf in frames:
            # A return address points after the call: look up the call itself.
            o = off if leaf else off - 1
            va = o
            for p_off, p_va, p_sz in segs:
                if p_off <= o < p_off + p_sz:
                    va = o - p_off + p_va
                    break
            addrs.append(va)
        cmd = [args.addr2line, "-f", "-C", "-a", "-e", mod]
        if not args.no_inline:
            cmd.insert(2, "-i")
        sys.stderr.write("resolving %d addresses in %s ...\n" % (len(addrs), mod))
        res = subprocess.run(cmd, input="".join("0x%x\n" % a for a in addrs), capture_output=True, text=True)
        lines = res.stdout.splitlines()
        # Output per address: "0x...", then pairs of (function, file:line).
        groups, cur = [], None
        for l in lines:
            if re.fullmatch(r"0x[0-9a-f]+", l):
                cur = []
                groups.append(cur)
            elif cur is not None:
                cur.append(l)
        if len(groups) != len(frames):
            sys.exit("addr2line returned %d groups for %d addresses (%s)" % (len(groups), len(frames), res.stderr[:400]))
        base = os.path.basename(mod)
        for fr, g in zip(frames, groups):
            fns = [label(g[i], g[i + 1] if i + 1 < len(g) else "") for i in range(0, len(g), 2)]
            fns = [f if f != "??" else "[%s+0x%x]" % (base, fr[1]) for f in fns] or ["[%s+0x%x]" % (base, fr[1])]
            names[fr] = fns
    return names


HASH = re.compile(r"::h[0-9a-f]{16}$")


def clean(fn):
    return HASH.sub("", fn.strip())


def label(fn, loc):
    """An inlined frame under line-tables-only debug info carries its short
    name only (`get`, `call_once<..>`): the source file tells them apart."""
    fn = clean(fn)
    if fn != "??" and "::" not in fn.split("<")[0]:
        f = loc.split(":")[0]
        if f and f != "??":
            fn += " @" + os.path.basename(f)
    return fn


def main():
    args = parse_args()
    stacks, meta = load(args)
    if not stacks:
        sys.exit("no samples in %s" % " ".join(args.inputs))
    names = symbolize(stacks, args)
    under = re.compile(args.under) if args.under else None
    not_under = re.compile(args.not_under) if args.not_under else None
    self_c, incl_c = collections.Counter(), collections.Counter()
    total = 0
    samples = 0
    folded = collections.Counter()
    for key, (nsamp, count) in stacks.items():
        # Leaf first, each address expanded innermost first.
        chain = [fn for fr in key for fn in names[fr]]
        if under and not any(under.search(f) for f in chain):
            continue
        if not_under and any(not_under.search(f) for f in chain):
            continue
        total += count
        samples += nsamp
        self_c[chain[0]] += count
        for f in set(chain):
            incl_c[f] += count
        if args.folded:
            folded[";".join(reversed(chain))] += count
    stats = collections.Counter()
    for st in meta["stats"].values():
        stats.update(st)
    span = (min(w[0] for w in meta["windows"]), max(w[1] for w in meta["windows"]))
    hz = ",".join(sorted(h for h in meta["hz"] if h))
    print("files %d, window %d..%d (%.1f s), hz %s, processes %d" % (meta["files"], span[0], span[1], (span[1] - span[0]) / 1000, hz, len(meta["stats"])))
    if stats:
        per = stats["handler_ns"] / max(stats["samples"], 1)
        print("process totals: threads %d samples %d dropped %d unmatched %d truncated %d, handler %.1f us/sample" % (
            stats["threads"], stats["samples"], stats["dropped"], stats["unmatched"], stats["truncated"], per / 1000))
    print("kept %d samples = %.3f CPU-s (%s)" % (samples, total / 1e9, " ".join(x for x in ("under /%s/" % args.under if under else "", "not under /%s/" % args.not_under if not_under else "") if x) or "all"))
    for title, c in (("SELF", self_c), ("INCLUSIVE", incl_c)):
        print("\n== top %d %s (CPU ms, %% of kept CPU) ==" % (args.top, title))
        for f, n in c.most_common(args.top):
            print("%10.1f %6.2f%%  %s" % (n / 1e6, 100.0 * n / total, f[:200]))
    if args.folded:
        with open(args.folded, "w") as out:
            for s, n in folded.most_common():
                out.write("%s %d\n" % (s, n // 1000))
        print("\nfolded stacks: %s" % args.folded)


if __name__ == "__main__":
    main()
