#!/usr/bin/env python3
# Copyright (c) 2017-2025 N42 Contributors
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Self-test of netfault.py on a two-member toy (no N42 binaries, no libp2p).

Member 0 (toy A) and member 1 (toy B) are framed-message TCP peers inside this
process; the proxy runs as a separate process. Every frame carries a sequence
number, its send time (CLOCK_MONOTONIC, shared by both processes on one host)
and a CRC of its payload, so the receiver measures one-way latency, ordering
and integrity. Each fault is set through the control socket (one through a
timeline, one through SIGHUP reload) and checked against its configured value.

Exit 0 when every check passes. Results: <log-dir>/selftest-results.json.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import signal
import socket
import statistics
import struct
import subprocess
import sys
import threading
import time
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
BASE = int(os.environ.get("NETFAULT_SELFTEST_BASE", "26800"))
RA, RB = BASE + 90, BASE + 91  # toy members' "real p2p ports"
RC = BASE + 92  # member 2: configured but never dialled, so "1->*" and "*->0" differ
P01, P10 = BASE + 1, BASE + 10  # P(i, j) = base + 10 i + j
HDR = struct.Struct("!IQQI")  # payload length, seq, send time ns, crc32
MIB = 1024 * 1024

RESULTS: list[dict] = []


def check(name: str, ok: bool, **detail) -> bool:
    RESULTS.append({"check": name, "pass": bool(ok), **detail})
    shown = ", ".join(f"{k}={v}" for k, v in detail.items())
    print(f"[{'PASS' if ok else 'FAIL'}] {name}: {shown}", flush=True)
    return ok


def ms(ns: float) -> float:
    return round(ns / 1e6, 3)


class Peer:
    """One end of a framed stream; records every frame it receives."""

    def __init__(self, reader, writer, echo: bool = False):
        self.r, self.w, self.echo = reader, writer, echo
        sock = writer.get_extra_info("socket")
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.rx: list[tuple[int, int, int, int]] = []  # seq, sent_ns, recv_ns, size
        self.rx_bytes = 0
        self.corrupt = 0
        self.out_of_order = 0
        self.closed: str | None = None
        self.closed_at = 0
        self.seq = 0
        self._ev = asyncio.Event()
        self.task = asyncio.create_task(self._recv())

    async def _recv(self):
        last = 0
        try:
            while True:
                hdr = await self.r.readexactly(HDR.size)
                n, seq, sent, crc = HDR.unpack(hdr)
                payload = await self.r.readexactly(n) if n else b""
                now = time.monotonic_ns()
                if zlib.crc32(payload) != crc:
                    self.corrupt += 1
                if not self.echo:
                    if seq != last + 1:
                        self.out_of_order += 1
                    last = seq
                self.rx.append((seq, sent, now, n))
                self.rx_bytes += HDR.size + n
                if self.echo:
                    self.w.write(hdr + payload)
                self._ev.set()
        except asyncio.IncompleteReadError:
            self.closed = "eof"
        except ConnectionResetError:
            self.closed = "reset"
        except OSError as e:
            self.closed = f"error:{e.errno}"
        self.closed_at = time.monotonic_ns()
        self._ev.set()

    def send(self, size: int = 64, payload: bytes | None = None, crc: int | None = None) -> None:
        self.seq += 1
        if payload is None:
            payload = os.urandom(size)
        if crc is None:
            crc = zlib.crc32(payload)
        self.w.write(HDR.pack(len(payload), self.seq, time.monotonic_ns(), crc) + payload)

    async def wait_count(self, n: int, timeout: float) -> bool:
        end = time.monotonic() + timeout
        while len(self.rx) < n and self.closed is None:
            left = end - time.monotonic()
            if left <= 0:
                return False
            self._ev.clear()
            try:
                await asyncio.wait_for(self._ev.wait(), left)
            except asyncio.TimeoutError:
                return False
        return len(self.rx) >= n

    async def wait_closed(self, timeout: float) -> bool:
        try:
            await asyncio.wait_for(asyncio.shield(self.task), timeout)
        except asyncio.TimeoutError:
            return False
        return True

    async def stream(self, interval: float, count: int, size: int = 64) -> None:
        t0 = time.monotonic()
        for k in range(count):
            if self.closed:
                return
            self.send(size)
            try:
                await self.w.drain()
            except (ConnectionError, OSError):
                return
            wait = t0 + (k + 1) * interval - time.monotonic()
            if wait > 0:
                await asyncio.sleep(wait)

    def close(self) -> None:
        self.w.transport.abort()
        self.task.cancel()


class Toy:
    """The two toy members: servers on RA (member 0) and RB (member 1)."""

    def __init__(self):
        self.accepted = {RA: asyncio.Queue(), RB: asyncio.Queue()}
        self.echo = False
        self.servers: dict = {}

    async def start(self, ports=(RA, RB)):
        for port in ports:
            self.servers[port] = await asyncio.start_server(
                lambda r, w, p=port: self._on(p, r, w), "127.0.0.1", port, reuse_address=True, limit=4 * MIB)

    async def stop(self, port: int):
        srv = self.servers.pop(port)
        srv.close()
        await srv.wait_closed()

    async def _on(self, port, r, w):
        await self.accepted[port].put(Peer(r, w, echo=self.echo))

    async def connect(self, port: int, server_port: int, echo: bool = False, timeout: float = 2.0):
        """Dials `port`; returns (client peer, server peer) or (client, None)."""
        self.echo = echo
        for q in self.accepted.values():
            while not q.empty():
                q.get_nowait()
        r, w = await asyncio.open_connection("127.0.0.1", port, limit=4 * MIB)
        c = Peer(r, w)
        try:
            s = await asyncio.wait_for(self.accepted[server_port].get(), timeout)
        except asyncio.TimeoutError:
            s = None
        return c, s


class Ctl:
    def __init__(self, path: str):
        self.path = path

    async def __call__(self, **cmd) -> dict:
        r, w = await asyncio.open_unix_connection(self.path)
        w.write((json.dumps(cmd) + "\n").encode())
        await w.drain()
        resp = json.loads(await r.readline())
        w.close()
        if not resp.get("ok", True):
            raise RuntimeError(f"ctl {cmd}: {resp}")
        return resp


def lat_ms(peer: Peer, lo_ns: int | None = None, hi_ns: int | None = None) -> list[float]:
    """One-way latencies of frames SENT within [lo, hi)."""
    return [
        (recv - sent) / 1e6
        for _, sent, recv, _ in peer.rx
        if (lo_ns is None or sent >= lo_ns) and (hi_ns is None or sent < hi_ns)
    ]


def pct(xs: list[float], p: float) -> float:
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(p / 100 * len(xs)))] if xs else float("nan")


# -- tests ---------------------------------------------------------------------


async def rtt_series(toy: Toy, port: int, server_port: int, n: int) -> list[float]:
    c, s = await toy.connect(port, server_port, echo=True)
    out = []
    for k in range(n):
        c.send(64)
        await c.w.drain()
        if not await c.wait_count(k + 1, 2.0):
            break
        seq, sent, recv, _ = c.rx[-1]
        out.append((recv - sent) / 1e6)
    c.close()
    s.close()
    return out


async def t_overhead(toy, ctl):
    direct = await rtt_series(toy, RB, RB, 2000)
    proxied = await rtt_series(toy, P01, RB, 2000)
    d50, d99 = statistics.median(direct), pct(direct, 99)
    p50, p99 = statistics.median(proxied), pct(proxied, 99)
    hop50, hop99 = (p50 - d50) / 2, (p99 - d99) / 2
    check("proxy added latency per hop (p50 < 1 ms)", hop50 < 1.0 and len(proxied) == 2000,
          direct_rtt_p50_ms=round(d50, 3), proxied_rtt_p50_ms=round(p50, 3),
          per_hop_p50_ms=round(hop50, 3), per_hop_p99_ms=round(hop99, 3))
    return hop50


async def bulk(peer: Peer, total: int, frame: int = 256 * 1024) -> None:
    payload = os.urandom(frame)
    crc = zlib.crc32(payload)
    sent = 0
    while sent < total:
        peer.send(payload=payload, crc=crc)
        sent += frame
        await peer.w.drain()


async def rx_rate(peer: Peer, total: int, timeout: float) -> float:
    t_start = None
    end = time.monotonic() + timeout
    while peer.rx_bytes < total and time.monotonic() < end:
        if t_start is None and peer.rx:
            t_start = peer.rx[0][2]
        await asyncio.sleep(0.005)
    last = peer.rx[-1][2] if peer.rx else 0
    first = peer.rx[0][2] if peer.rx else 0
    return peer.rx_bytes / MIB / max(1e-9, (last - first) / 1e9)


async def t_throughput(toy, ctl):
    total = 384 * MIB
    c, s = await toy.connect(P01, RB)
    send = asyncio.create_task(bulk(c, total))
    rate = await rx_rate(s, total, 60)
    await send
    ok1 = check("throughput one direction (>= 64 MiB/s)", rate >= 64 and s.corrupt == 0,
                mib_per_s=round(rate, 1), corrupt=s.corrupt)
    c.close()
    s.close()
    total = 192 * MIB
    c, s = await toy.connect(P01, RB)
    t1 = asyncio.create_task(bulk(c, total))
    t2 = asyncio.create_task(bulk(s, total))
    r1, r2 = await asyncio.gather(rx_rate(s, total, 60), rx_rate(c, total, 60))
    await asyncio.gather(t1, t2)
    ok2 = check("throughput both directions at once (each >= 64 MiB/s)", min(r1, r2) >= 64,
                fwd_mib_per_s=round(r1, 1), rev_mib_per_s=round(r2, 1))
    c.close()
    s.close()
    return ok1 and ok2


async def t_delay(toy, ctl):
    c, s = await toy.connect(P01, RB)
    await ctl(link="0->1", action="delay", ms=50)
    await asyncio.gather(c.stream(0.04, 50), s.stream(0.04, 50))
    await s.wait_count(50, 2)
    fwd, rev = lat_ms(s), lat_ms(c)
    m = statistics.median(fwd)
    check("delay 50 ms on 0->1 (median within +-10%)", abs(m - 50) <= 5 and len(fwd) == 50,
          median_ms=round(m, 2), min_ms=round(min(fwd), 2), max_ms=round(max(fwd), 2))
    check("delay leaves 1->0 untouched (median < 2 ms)", statistics.median(rev) < 2,
          rev_median_ms=round(statistics.median(rev), 3))
    await ctl(link="*", action="heal")
    c.close()
    s.close()


async def t_jitter(toy, ctl):
    c, s = await toy.connect(P01, RB)
    await ctl(link="0->1", action="delay", ms=50, jitter_ms=20, dist="uniform")
    await c.stream(0.05, 80)
    await s.wait_count(80, 2)
    xs = lat_ms(s)
    mean, sd = statistics.mean(xs), statistics.stdev(xs)
    exp_sd = 20 / 3 ** 0.5
    check("jitter uniform 50+-20 ms (mean +-10%, sd +-25%, range inside [30,70]+2)",
          abs(mean - 50) <= 5 and abs(sd - exp_sd) <= 0.25 * exp_sd and min(xs) >= 29.5 and max(xs) <= 72
          and s.out_of_order == 0 and s.corrupt == 0,
          mean_ms=round(mean, 2), sd_ms=round(sd, 2), expected_sd_ms=round(exp_sd, 2),
          min_ms=round(min(xs), 2), max_ms=round(max(xs), 2), reordered=s.out_of_order)
    c.close()
    s.close()
    c, s = await toy.connect(P01, RB)
    await ctl(link="0->1", action="delay", ms=50, jitter_ms=10, dist="normal")
    await c.stream(0.06, 80)
    await s.wait_count(80, 2)
    xs = lat_ms(s)
    mean, sd = statistics.mean(xs), statistics.stdev(xs)
    check("jitter normal 50 ms sd 10 (mean +-10%, sd +-25%, in order)",
          abs(mean - 50) <= 5 and abs(sd - 10) <= 2.5 and s.out_of_order == 0 and s.corrupt == 0,
          mean_ms=round(mean, 2), sd_ms=round(sd, 2), reordered=s.out_of_order)
    await ctl(link="*", action="heal")
    c.close()
    s.close()


def gaps_s(peer: Peer) -> list[float]:
    t = [recv for _, _, recv, _ in peer.rx]
    return [(b - a) / 1e9 for a, b in zip(t, t[1:])]


async def t_stall(toy, ctl):
    c, s = await toy.connect(P01, RB)

    async def later():
        await asyncio.sleep(0.8)
        await ctl(link="0->1", action="stall", duration_s=1.0)

    await asyncio.gather(c.stream(0.01, 250), s.stream(0.01, 250), later())
    await s.wait_count(250, 3)
    g = max(gaps_s(s))
    check("stall 1.0 s one-shot on 0->1 (largest gap +-10%, nothing lost)",
          0.9 <= g <= 1.1 and len(s.rx) == 250 and s.out_of_order == 0 and s.corrupt == 0,
          largest_gap_s=round(g, 3), received=len(s.rx), sent=250)
    check("stall leaves 1->0 flowing (largest gap < 0.1 s)", max(gaps_s(c)) < 0.1,
          rev_largest_gap_s=round(max(gaps_s(c)), 3))
    c.close()
    s.close()
    c, s = await toy.connect(P01, RB)
    await ctl(link="0->1", action="stall", duration_s=0.25, every_s=1.0)
    await c.stream(0.01, 320)
    await s.wait_count(320, 2)
    big = [x for x in gaps_s(s) if x > 0.15]
    check("stall windows 0.25 s every 1.0 s over 3.2 s (3 windows, each +-15%)",
          len(big) in (3, 4) and all(0.21 <= x <= 0.29 for x in big) and len(s.rx) == 320,
          windows=len(big), window_s=[round(x, 3) for x in big])
    await ctl(link="*", action="heal")
    c.close()
    s.close()


async def t_reset(toy, ctl):
    c, s = await toy.connect(P01, RB)
    t0 = time.monotonic_ns()
    await ctl(link="0->1", action="reset", p=1.0, interval_s=0.5)
    closed = await c.wait_closed(2.0)
    dt = (c.closed_at - t0) / 1e9 if closed else None
    check("reset p=1 every 0.5 s (RST within one interval)",
          closed and c.closed == "reset" and dt is not None and dt <= 0.6,
          seen=c.closed, after_s=round(dt, 3) if dt else None)
    s.close()
    await ctl(link="0->1", action="reset", p=0.5, interval_s=0.2)
    resets, t_end = 0, time.monotonic() + 4.0
    while time.monotonic() < t_end:
        c, s = await toy.connect(P01, RB)
        await c.wait_closed(max(0.0, t_end - time.monotonic()))
        if c.closed == "reset":
            resets += 1
        c.close()
        if s:
            s.close()
    # 20 intervals at p = 0.5: mean 10, sd 2.2.
    check("reset p=0.5 every 0.2 s for 4 s (count in 4..16, expected 10)", 4 <= resets <= 16, resets=resets)
    await ctl(link="*", action="heal")
    c, s = await toy.connect(P01, RB)
    await ctl(link="0<->1", action="reset")
    ok = await c.wait_closed(1.0)
    check("reset once, now", ok and c.closed == "reset", seen=c.closed)
    s.close()


async def t_oneway(toy, ctl):
    c, s = await toy.connect(P01, RB)
    t0 = time.monotonic_ns()

    async def script():
        await asyncio.sleep(0.5)
        await ctl(link="0->1", action="blackhole", mode="hold")
        await asyncio.sleep(1.0)
        await ctl(link="0->1", action="heal")

    await asyncio.gather(c.stream(0.02, 125), s.stream(0.02, 125), script())
    await s.wait_count(125, 2)
    lo, hi = t0 + int(0.55e9), t0 + int(1.5e9)
    fwd_in = [1 for _, _, recv, _ in s.rx if lo <= recv < hi - int(0.02e9)]
    rev_in = [(recv - sent) / 1e6 for _, sent, recv, _ in c.rx if lo <= recv < hi]
    check("one-way partition 0->1 (hold): 0->1 stops, 1->0 flows, held bytes released in order on heal",
          not fwd_in and len(rev_in) >= 40 and statistics.median(rev_in) < 2 and len(s.rx) == 125
          and s.out_of_order == 0 and s.corrupt == 0,
          fwd_frames_in_window=len(fwd_in), rev_frames_in_window=len(rev_in),
          rev_median_ms=round(statistics.median(rev_in), 3) if rev_in else None,
          fwd_after_heal=len(s.rx), sent=125)
    c.close()
    s.close()
    c, s = await toy.connect(P01, RB)
    await ctl(link="0->1", action="blackhole", mode="drop")
    await asyncio.gather(c.stream(0.01, 20), s.stream(0.01, 20))
    await c.wait_count(20, 1)
    await asyncio.sleep(0.2)
    got_fwd, got_rev = len(s.rx), len(c.rx)
    await ctl(link="0->1", action="heal")
    reset = await c.wait_closed(1.0)
    c2, s2 = await toy.connect(P01, RB, echo=True)
    c2.send()
    await c2.w.drain()
    fresh = await c2.wait_count(1, 1.0)
    check("one-way partition 0->1 (drop): 0->1 discarded, 1->0 flows, reset on heal, new connection clean",
          got_fwd == 0 and got_rev == 20 and reset and c.closed == "reset" and fresh,
          fwd=got_fwd, rev=got_rev, on_heal=c.closed, new_conn_ok=fresh)
    for p in (c, s, c2, s2):
        p.close()


async def try_conn(toy, port, server_port) -> bool:
    """True when a new connection through `port` reaches the toy and echoes."""
    try:
        c, s = await toy.connect(port, server_port, echo=True, timeout=0.5)
    except OSError:
        return False
    if s is None:
        await c.wait_closed(0.5)
        c.close()
        return False
    c.send()
    try:
        await c.w.drain()
    except OSError:
        pass
    ok = await c.wait_count(1, 0.5)
    c.close()
    s.close()
    return ok


async def t_full(toy, ctl):
    c, s = await toy.connect(P01, RB)
    await ctl(link="0<->1", action="partition")
    await asyncio.gather(c.stream(0.02, 10), s.stream(0.02, 10))
    await asyncio.sleep(0.5)
    a, b = len(s.rx), len(c.rx)
    new01 = await try_conn(toy, P01, RB)
    new10 = await try_conn(toy, P10, RA)
    await ctl(link="0<->1", action="heal")
    reset = await c.wait_closed(1.0)
    after01 = await try_conn(toy, P01, RB)
    after10 = await try_conn(toy, P10, RA)
    check("full partition 0<->1: both directions stop, new connections refused, heal restores",
          a == 0 and b == 0 and not new01 and not new10 and reset and after01 and after10,
          fwd=a, rev=b, new_conn_during=[new01, new10], reset_on_heal=c.closed, new_conn_after=[after01, after10])
    c.close()
    s.close()


async def t_bandwidth(toy, ctl):
    cap = 4_000_000
    c, s = await toy.connect(P01, RB)
    await ctl(link="0->1", action="bandwidth", bytes_per_s=cap)
    t0 = time.monotonic()
    payload = os.urandom(16 * 1024)
    crc = zlib.crc32(payload)

    async def flood():
        while time.monotonic() - t0 < 3.2:
            c.send(payload=payload, crc=crc)
            await c.w.drain()

    marks = {}

    async def sample():
        await asyncio.sleep(0.5)
        marks["a"] = (time.monotonic(), s.rx_bytes)
        await asyncio.sleep(2.5)
        marks["b"] = (time.monotonic(), s.rx_bytes)

    f = asyncio.create_task(flood())
    await asyncio.gather(sample(), s.stream(0.02, 120))
    rate = (marks["b"][1] - marks["a"][1]) / (marks["b"][0] - marks["a"][0])
    rev = lat_ms(c)
    check("bandwidth cap 4,000,000 B/s on 0->1 (+-10%)", abs(rate - cap) <= 0.1 * cap,
          measured_bytes_per_s=int(rate))
    check("bandwidth cap leaves 1->0 untouched (median < 2 ms)", statistics.median(rev) < 2,
          rev_median_ms=round(statistics.median(rev), 3))
    f.cancel()
    c.close()
    s.close()
    await ctl(link="*", action="heal")


async def t_timeline(toy, ctl, logdir):
    path = os.path.join(logdir, "selftest-timeline.json")
    with open(path, "w") as f:
        json.dump({"events": [
            {"t": 0.3, "link": "0->1", "action": "delay", "ms": 30},
            {"t": 1.0, "link": "*", "action": "heal"},
        ]}, f)
    c, s = await toy.connect(P01, RB)
    t0 = time.monotonic_ns()
    await ctl(cmd="timeline", file=path)
    await c.stream(0.02, 75)
    await s.wait_count(75, 2)
    mid = lat_ms(s, t0 + int(0.4e9), t0 + int(0.9e9))
    late = lat_ms(s, t0 + int(1.1e9))
    rows = [l.rstrip("\n").split("\t") for l in open(os.path.join(logdir, "events.tsv"))]
    tl = [(r[6], float(r[3])) for r in rows[1:] if r[4] == "timeline" and r[6] in ("delay", "heal")]
    tl_ok = len(tl) >= 2 and abs(tl[-2][1] - 0.3) < 0.05 and abs(tl[-1][1] - 1.0) < 0.05
    check("timeline file: delay 30 ms at t=0.3, heal at t=1.0, transitions logged with timestamps",
          abs(statistics.median(mid) - 30) <= 3 and statistics.median(late) < 2 and tl_ok,
          window_median_ms=round(statistics.median(mid), 2), after_heal_median_ms=round(statistics.median(late), 3),
          logged=tl[-2:])
    c.close()
    s.close()


async def t_reload(toy, ctl, proxy_pid, faults):
    with open(faults, "w") as f:
        json.dump([{"link": "1->0", "action": "delay", "ms": 20}], f)
    os.kill(proxy_pid, signal.SIGHUP)
    await asyncio.sleep(0.2)
    c, s = await toy.connect(P01, RB)
    await s.stream(0.02, 20)
    await c.wait_count(20, 1)
    m1 = statistics.median(lat_ms(c))
    with open(faults, "w") as f:
        json.dump([], f)
    os.kill(proxy_pid, signal.SIGHUP)
    await asyncio.sleep(0.2)
    n = len(c.rx)
    await s.stream(0.02, 20)
    await c.wait_count(n + 20, 1)
    m2 = statistics.median([(r - t) / 1e6 for _, t, r, _ in c.rx[n:]])
    check("SIGHUP reload of a fault file (20 ms on 1->0, then empty)", abs(m1 - 20) <= 2 and m2 < 2,
          with_file_ms=round(m1, 2), after_empty_ms=round(m2, 3))
    c.close()
    s.close()


def t_counters(logdir):
    rows = [l.rstrip("\n").split("\t") for l in open(os.path.join(logdir, "counters.tsv"))][1:]
    fwd = [int(r[4]) for r in rows if r[3] == "0->1"]
    check("counters.tsv rows per link with byte totals",
          len(fwd) >= 3 and fwd[-1] > 384 * MIB and all(b >= a for a, b in zip(fwd, fwd[1:])),
          rows_0to1=len(fwd), bytes_0to1=fwd[-1] if fwd else 0)


async def t_bypass(toy, cfg_path, logdir):
    c, s = await toy.connect(RB, RB)
    await asyncio.sleep(1.5)  # the proxy's own scan runs every second in the self-test
    cmd = [sys.executable, os.path.join(HERE, "netfault.py"), "bypass-check", "--config", cfg_path, "--log-dir", logdir]
    r1 = subprocess.run(cmd, capture_output=True, text=True)
    c.close()
    s.close()
    await asyncio.sleep(0.2)
    r2 = subprocess.run(cmd, capture_output=True, text=True)
    logged = any("\tBYPASS\t" in l for l in open(os.path.join(logdir, "events.tsv")))
    check("bypass-check flags a direct connection to a member's real port, clean without it",
          r1.returncode == 1 and "member 1" in r1.stdout and r2.returncode == 0 and logged,
          with_direct=r1.returncode, without=r2.returncode, proxy_logged_bypass=logged)


async def t_heal_all(toy, ctl):
    await ctl(link="*", action="heal")
    st = await ctl(cmd="status")
    active = {k: v["faults"] for k, v in st["links"].items() if v["faults"]}
    xs = await rtt_series(toy, P01, RB, 300)
    check("heal * : no fault left, latency back to clean", not active and statistics.median(xs) < 2,
          active=active, rtt_p50_ms=round(statistics.median(xs), 3))


async def status_link(ctl, name: str) -> dict:
    return (await ctl(cmd="status"))["links"][name]


async def t_overlap(toy, ctl):
    """Two overlapping hold rules on 1->0; healing one must leave the other in force."""
    c, s = await toy.connect(P01, RB)
    ra = await ctl(link="1->*", action="blackhole", mode="hold")
    rb = await ctl(link="*->0", action="blackhole", mode="hold")
    await asyncio.gather(s.stream(0.01, 40), c.stream(0.01, 40))
    h1 = await ctl(link="*->0", action="heal")
    await asyncio.sleep(0.2)
    await s.stream(0.01, 40)
    await asyncio.sleep(0.6)
    held_rx = len(c.rx)
    still = (await status_link(ctl, "1->0"))["faults"]
    h2 = await ctl(link="1->*", action="heal")
    got = await c.wait_count(80, 2.0)
    check("overlap: hold 1->*, hold *->0, heal *->0 keeps 1->0 held; heal 1->* releases it in order",
          held_rx == 0 and still.get("blackhole") == "hold" and h1.get("removed") == [rb["rule"]]
          and h2.get("removed") == [ra["rule"]] and got and len(c.rx) == 80 and c.out_of_order == 0
          and c.corrupt == 0 and c.closed is None and len(s.rx) == 40,
          rx_while_one_rule_left=held_rx, state_after_first_heal=still, first_heal=h1, second_heal=h2,
          delivered=len(c.rx), reordered=c.out_of_order, corrupt=c.corrupt, fwd=len(s.rx))
    c.close()
    s.close()
    await ctl(link="*", action="heal")


async def t_direction(toy, ctl):
    """The link is the byte direction, not the dialler: 1->0 stops what member 1 sends."""
    res = {}
    for label, port, srv_port in (("0 dials 1", P01, RB), ("1 dials 0", P10, RA)):
        c, s = await toy.connect(port, srv_port)
        sender, receiver = (s, c) if port == P01 else (c, s)  # member 1's end, member 0's end
        await ctl(link="1->0", action="blackhole", mode="hold")
        await asyncio.gather(sender.stream(0.01, 20), receiver.stream(0.01, 20))
        await asyncio.sleep(0.3)
        stopped, other = len(receiver.rx), len(sender.rx)
        await ctl(link="1->0", action="heal")
        after = await receiver.wait_count(20, 1.0)
        res[label] = (stopped, other, after and receiver.out_of_order == 0 and receiver.corrupt == 0)
        c.close()
        s.close()
    check("direction: 1->0 stops member 1's bytes whoever dialled, 0->1 flows, heal delivers",
          all(v[0] == 0 and v[1] == 20 and v[2] for v in res.values()),
          **{k.replace(" ", "_"): {"held_1to0": v[0], "flowed_0to1": v[1], "released_ok": v[2]}
             for k, v in res.items()})


def raw_receiver(lsock: socket.socket, expected: int, out: dict) -> None:
    """Blocking receiver: counts every recv() call, zero-byte returns, and hashes the stream."""
    conn, _ = lsock.accept()
    conn.settimeout(10)
    h = hashlib.sha256()
    calls = zeros = zeros_early = total = 0
    try:
        while True:
            b = conn.recv(65536)
            calls += 1
            if not b:
                zeros += 1
                zeros_early += total < expected
                break
            total += len(b)
            h.update(b)
    except OSError as e:
        out["error"] = str(e)
    conn.close()
    out.update(calls=calls, zeros=zeros, zeros_before_end=zeros_early, total=total, sha=h.hexdigest())


async def t_no_empty(toy, ctl):
    """Hold and heal: the receiver gets exactly the sent bytes, no zero-length recv before EOF."""
    await toy.stop(RB)
    ok_all, detail = True, {}
    try:
        for label, pre in (("plain", []), ("bandwidth+delay", [
                dict(link="0->1", action="bandwidth", bytes_per_s=2_000_000),
                dict(link="0->1", action="delay", ms=5, jitter_ms=4)])):
            lsock = socket.socket()
            lsock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            lsock.bind(("127.0.0.1", RB))
            lsock.listen(1)
            chunks = [os.urandom(n) for n in [1, 2, 3, 100, 1500, 65536, 7, 300000, 1, 4096] * 4]
            stream = b"".join(chunks)
            out: dict = {}
            th = threading.Thread(target=raw_receiver, args=(lsock, len(stream), out), daemon=True)
            th.start()
            for cmd in pre:
                await ctl(**cmd)
            r, w = await asyncio.open_connection("127.0.0.1", P01)
            w.get_extra_info("socket").setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            for k, ch in enumerate(chunks):
                if k == 8:
                    await ctl(link="0->1", action="blackhole", mode="hold")
                if k == 24:
                    await asyncio.sleep(0.3)
                    await ctl(link="0->1", action="heal")
                w.write(ch)
                await w.drain()
                await asyncio.sleep(0.002)
            w.write_eof()
            await asyncio.to_thread(th.join, 15)
            w.close()
            lsock.close()
            ew = (await status_link(ctl, "0->1"))["empty_writes"]
            await ctl(link="*", action="heal")
            ok = (out.get("total") == len(stream) and out.get("sha") == hashlib.sha256(stream).hexdigest()
                  and out.get("zeros_before_end") == 0 and out.get("zeros") == 1 and ew == 0 and "error" not in out)
            ok_all &= ok
            detail[label.replace("+", "_")] = {"sent": len(stream), "recv_bytes": out.get("total"),
                                               "recv_calls": out.get("calls"),
                                               "zero_recv_before_eof": out.get("zeros_before_end"),
                                               "proxy_empty_writes": ew, "intact": out.get("sha") ==
                                               hashlib.sha256(stream).hexdigest()}
    finally:
        await toy.start((RB,))
    check("no empty writes: hold+heal delivers exactly the sent stream, no zero-length recv before EOF",
          ok_all, **detail)


async def t_drop_overlap(toy, ctl):
    """drop beats hold; the connection is reset when the link stops dropping, not before."""
    c, s = await toy.connect(P01, RB)
    await ctl(link="0->*", action="blackhole", mode="drop")
    await ctl(link="*->1", action="blackhole", mode="hold")
    await c.stream(0.01, 10)
    await ctl(link="*->1", action="heal")
    await asyncio.sleep(0.3)
    alive = c.closed is None
    await c.stream(0.01, 10)
    await asyncio.sleep(0.2)
    got = len(s.rx)
    await ctl(link="0->*", action="heal")
    reset = await c.wait_closed(1.0)
    fresh = await try_conn(toy, P01, RB)
    check("drop 0->* + hold *->1: heal *->1 keeps dropping (no reset), heal 0->* resets, new conn clean",
          alive and got == 0 and reset and c.closed == "reset" and fresh,
          alive_after_first_heal=alive, fwd=got, on_last_heal=c.closed, new_conn_ok=fresh)
    c.close()
    s.close()
    c, s = await toy.connect(P01, RB)
    await ctl(link="0->1", action="blackhole", mode="drop")
    await ctl(link="0->*", action="blackhole", mode="hold")
    await c.stream(0.01, 5)
    await asyncio.sleep(0.1)
    await ctl(link="0->1", action="heal")
    reset = await c.wait_closed(1.0)
    state = (await status_link(ctl, "0->1"))["faults"]
    await ctl(link="*", action="heal")
    check("drop healed under a remaining hold: link turns hold, the connection that lost bytes is reset",
          reset and c.closed == "reset" and len(s.rx) == 0 and state.get("blackhole") == "hold",
          on_heal=c.closed, fwd=len(s.rx), state_after=state)
    c.close()
    s.close()


async def main() -> int:
    logdir = os.environ.get("NETFAULT_SELFTEST_DIR") or os.path.join(HERE, ".selftest")
    os.makedirs(logdir, exist_ok=True)
    for f in ("events.tsv", "counters.tsv", "selftest-results.json"):
        try:
            os.unlink(os.path.join(logdir, f))
        except FileNotFoundError:
            pass
    busy = subprocess.run(["ss", "-ltnH"], capture_output=True, text=True).stdout
    for p in (RA, RB, RC, P01, P10, BASE + 2, BASE + 12, BASE + 20, BASE + 21):
        if f":{p} " in busy:
            print(f"port {p} is already listening; set NETFAULT_SELFTEST_BASE", file=sys.stderr)
            return 2
    cfg = {
        "port_base": BASE, "port_stride": 10, "listen_host": "127.0.0.1",
        "members": [{"id": 0, "host": "127.0.0.1", "p2p_port": RA}, {"id": 1, "host": "127.0.0.1", "p2p_port": RB},
                    {"id": 2, "host": "127.0.0.1", "p2p_port": RC}],
    }
    cfg_path = os.path.join(logdir, "selftest-config.json")
    faults = os.path.join(logdir, "selftest-faults.json")
    with open(cfg_path, "w") as f:
        json.dump(cfg, f)
    with open(faults, "w") as f:
        json.dump([], f)
    ctl_path = os.path.join(logdir, "ctl.sock")
    proxy = subprocess.Popen([
        sys.executable, os.path.join(HERE, "netfault.py"), "run", "--config", cfg_path, "--log-dir", logdir,
        "--counter-interval", "1", "--bypass-interval", "1", "--faults-file", faults,
    ])
    try:
        ctl = Ctl(ctl_path)
        for _ in range(100):
            try:
                await ctl(cmd="status")
                break
            except (OSError, ValueError):
                await asyncio.sleep(0.05)
        toy = Toy()
        await toy.start()
        await t_overhead(toy, ctl)
        await t_throughput(toy, ctl)
        await t_delay(toy, ctl)
        await t_jitter(toy, ctl)
        await t_stall(toy, ctl)
        await t_reset(toy, ctl)
        await t_oneway(toy, ctl)
        await t_full(toy, ctl)
        await t_bandwidth(toy, ctl)
        await t_overlap(toy, ctl)
        await t_direction(toy, ctl)
        await t_no_empty(toy, ctl)
        await t_drop_overlap(toy, ctl)
        await t_timeline(toy, ctl, logdir)
        await t_reload(toy, ctl, proxy.pid, faults)
        await t_bypass(toy, cfg_path, logdir)
        await t_heal_all(toy, ctl)
        t_counters(logdir)
    finally:
        proxy.send_signal(signal.SIGTERM)
        try:
            proxy.wait(5)
        except subprocess.TimeoutExpired:
            proxy.kill()
    with open(os.path.join(logdir, "selftest-results.json"), "w") as f:
        json.dump(RESULTS, f, indent=1)
    failed = [r["check"] for r in RESULTS if not r["pass"]]
    print(f"\n{len(RESULTS) - len(failed)}/{len(RESULTS)} checks passed; logs in {logdir}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
