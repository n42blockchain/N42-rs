#!/usr/bin/env python3
# Copyright (c) 2017-2025 N42 Contributors
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Userspace TCP fault proxy for N42 mixed-client devnets (no root, no tc/netem).

One listening port per directed member pair: member i dials P(i, j) instead of
member j's real p2p port, and the proxy forwards to j. libp2p authenticates
peers inside the Noise handshake, so a plain TCP relay is transparent.

Faults are kept per DIRECTED LINK, keyed by the direction the bytes flow, not by
who dialled: the connection i made through P(i, j) carries i->j bytes (link
i->j) and j->i bytes (link j->i), and so does the connection j made through
P(j, i). A fault on link i->j therefore applies to i->j bytes on every
connection between i and j.

Actions (timeline events, control commands and the reload file share one shape,
`{"link": ..., "action": ..., <params>}`, plus `"t"` on a timeline):

  delay      ms, jitter_ms (0), dist uniform|normal. Per chunk, release times
             are kept monotone, so bytes are never reordered within a stream.
  stall      duration_s, every_s (0 = one shot from now). Bytes are held and
             then resumed; nothing is lost. This, with `reset`, is what "loss"
             means here: TCP cannot drop bytes without corrupting the stream.
  reset      p (1.0), interval_s (0 = once, now). Each interval every live
             connection of the member PAIR is reset (RST) with probability p.
             A reset always kills both directions, so it is pair-level.
  blackhole  (alias partition_oneway) mode hold|drop (hold). Bytes on this
             direction stop; the reverse direction keeps flowing. hold: the
             bytes are buffered (TCP back-pressure beyond the queue cap) and
             released in order on heal. drop: they are discarded, and since the
             stream is then corrupt, the connection is reset on heal.
  partition  mode hold|drop (drop). Pair-level: both directions blackholed and
             new connections between the two members refused (accepted and
             reset at once).
  bandwidth  bytes_per_s (0 clears). Token bucket per direction, shared by every
             connection on the link.
  heal       removes fault RULES (see below); held bytes are released and
             connections that lost bytes are reset once no rule keeps the link
             in that state. reset: true also resets every connection of the pair.
  note       logs a marker only.

Faults are RULE-scoped. Every action that faults links (delay, stall, reset
with interval_s, blackhole, partition, bandwidth) creates a rule with an id
over the links its spec expands to. A link's effective state is the fold of
the active rules covering it, oldest first:
  blackhole  drop if any covering rule drops, else hold if any holds; refuse
             (new connections) if any partition rule covers either direction.
             A blackhole beats every other fault on the link.
  delay, bandwidth, periodic reset, stall
             the newest covering rule of that kind wins (as one link state used
             to be overwritten); a later rule with ms 0 / bytes_per_s 0 /
             duration_s 0 therefore clears the kind until it is healed itself.
heal <spec> removes every rule whose link set lies inside the spec's; a rule
that extends beyond the spec is kept whole, so healing "*->2" leaves an older
"4->*" rule covering 4->2 in force. Only on a link of the spec that no removed
rule covered does the heal cut that link out of the rules covering it (so
"heal 1->0" still clears 1->0 out of a "1->*" rule). "heal *" clears everything.
A link is clean only when no rule covers it.

Link specs: "i->j", "i<->j" (both directions), "*" (all), "i->*", "*->j",
and comma-separated lists of these.

Logs (in --log-dir): events.tsv (every fault transition, connection open,
refusal, reset and detected bypass, with wall and relative timestamps) and
counters.tsv (per directed link, every --counter-interval seconds).

Subcommands: run, ctl, ports, peers, bypass-check. See README.md.
"""

from __future__ import annotations

import argparse
import asyncio
import collections
import datetime
import json
import os
import random
import re
import signal
import socket
import struct
import subprocess
import sys
import time

DEFAULT_BASE = 26600
DEFAULT_STRIDE = 10
CHUNK = 256 * 1024
QUEUE_CAP = 32 * 1024 * 1024  # bytes buffered per direction before back-pressure
STREAM_LIMIT = 1024 * 1024


def proxy_port(cfg: dict, i: int, j: int) -> int:
    """P(i, j): the port member i dials to reach member j."""
    return int(cfg.get("port_base", DEFAULT_BASE)) + int(cfg.get("port_stride", DEFAULT_STRIDE)) * i + j


def load_config(path: str) -> dict:
    with open(path) as f:
        cfg = json.load(f)
    ids = [int(m["id"]) for m in cfg["members"]]
    stride = int(cfg.get("port_stride", DEFAULT_STRIDE))
    if len(set(ids)) != len(ids) or min(ids) < 0 or max(ids) >= stride:
        raise SystemExit(f"member ids must be distinct and in 0..{stride - 1} (port_stride)")
    return cfg


def parse_links(spec: str, ids: list[int]) -> list[tuple[int, int]]:
    """Expands a link spec into directed (src, dst) pairs."""
    out: list[tuple[int, int]] = []
    for part in str(spec).split(","):
        part = part.strip()
        if not part:
            continue
        if part == "*":
            out += [(i, j) for i in ids for j in ids if i != j]
            continue
        m = re.fullmatch(r"(\*|\d+)\s*(<->|->)\s*(\*|\d+)", part)
        if not m:
            raise ValueError(f"bad link spec {part!r}")
        a, arrow, b = m.groups()
        srcs = ids if a == "*" else [int(a)]
        dsts = ids if b == "*" else [int(b)]
        for i in srcs:
            for j in dsts:
                if i == j:
                    continue
                if i not in ids or j not in ids:
                    raise ValueError(f"unknown member in {part!r}")
                out.append((i, j))
                if arrow == "<->":
                    out.append((j, i))
    seen: set = set()
    return [x for x in out if not (x in seen or seen.add(x))]


class Rule:
    """One fault rule: an action with its parameters over a set of directed links."""

    def __init__(self, rid: int, action: str, spec: str, params: dict, links: list[tuple[int, int]], now: float):
        self.id = rid
        self.action = action
        self.spec = spec
        self.params = params
        self.links = set(links)
        self.t = now

    def fold(self, l: "LinkState") -> None:
        """Applies this rule on top of the state folded so far (rules oldest first)."""
        p = self.params
        if self.action == "delay":
            l.delay_ms = float(p.get("ms", 0))
            l.jitter_ms = float(p.get("jitter_ms", 0))
            l.dist = p.get("dist", "uniform")
        elif self.action == "stall":
            dur = float(p.get("duration_s", 0))
            every = float(p.get("every_s", 0))
            if every > 0:
                l.stall_every, l.stall_dur, l.stall_t0 = every, dur, self.t
            else:
                l.stall_until = self.t + dur
                if dur == 0:
                    l.stall_every = l.stall_dur = 0.0
        elif self.action == "reset":
            l.reset_p, l.reset_interval, l.reset_rule = float(p.get("p", 1.0)), float(p["interval_s"]), self.id
        elif self.action in ("blackhole", "partition"):
            mode = p.get("mode", "hold" if self.action == "blackhole" else "drop")
            l.blackhole = "drop" if "drop" in (mode, l.blackhole) else "hold"
            if self.action == "partition":
                l.refuse = True
        elif self.action == "bandwidth":
            l.rate = max(0.0, float(p.get("bytes_per_s", 0)))

    def describe(self) -> dict:
        return {"id": self.id, "action": self.action, "spec": self.spec, "params": self.params,
                "links": sorted(f"{i}->{j}" for i, j in self.links)}


class LinkState:
    """Fault state and counters of one directed link src->dst."""

    def __init__(self, src: int, dst: int):
        self.src, self.dst = src, dst
        self.bytes = 0
        self.bytes_last = 0
        self.queued = 0
        self.dropped = 0
        self.resets = 0
        self.empty_writes = 0  # writes of zero bytes the data path refused (must stay 0)
        self._ev = asyncio.Event()
        self.clear()
        self.burst = 0.0
        self.tokens = 0.0
        self.tlast = 0.0
        self.reset_next = 0.0

    @property
    def name(self) -> str:
        return f"{self.src}->{self.dst}"

    def clear(self) -> None:
        self.delay_ms = 0.0
        self.jitter_ms = 0.0
        self.dist = "uniform"
        self.blackhole: str | None = None
        self.refuse = False
        self.stall_until = 0.0
        self.stall_every = 0.0
        self.stall_dur = 0.0
        self.stall_t0 = 0.0
        self.rate = 0.0
        self.reset_p = 0.0
        self.reset_interval = 0.0
        self.reset_rule: int | None = None

    def recompute(self, rules: list[Rule], now: float) -> None:
        """Sets the effective state from the active rules covering this link."""
        old_rate, old_reset = self.rate, (self.reset_rule, self.reset_interval)
        self.clear()
        for r in rules:
            if (self.src, self.dst) in r.links:
                r.fold(self)
        if self.rate != old_rate:
            self.set_rate(self.rate)
        if (self.reset_rule, self.reset_interval) != old_reset and self.reset_p > 0:
            self.reset_next = now + self.reset_interval

    def notify(self) -> None:
        self._ev.set()
        self._ev = asyncio.Event()

    async def wait_change(self, timeout: float | None) -> None:
        ev = self._ev
        try:
            await asyncio.wait_for(ev.wait(), timeout)
        except asyncio.TimeoutError:
            pass

    def sample_delay_s(self) -> float:
        d = self.delay_ms
        if self.jitter_ms > 0:
            if self.dist == "normal":
                d += random.gauss(0.0, self.jitter_ms)
            else:
                d += random.uniform(-self.jitter_ms, self.jitter_ms)
        return max(0.0, d) / 1000.0

    def stall_end(self, now: float) -> float | None:
        """When the stall covering `now` ends, or None if not stalled."""
        if now < self.stall_until:
            return self.stall_until
        if self.stall_every > 0 and self.stall_dur > 0:
            phase = (now - self.stall_t0) % self.stall_every
            if phase < self.stall_dur:
                return now + (self.stall_dur - phase)
        return None

    def set_rate(self, bps: float) -> None:
        self.rate = max(0.0, float(bps))
        self.burst = max(2048.0, self.rate * 0.02)
        self.tokens = self.burst
        self.tlast = time.monotonic()

    async def take(self, n: int) -> None:
        while self.rate > 0:
            now = time.monotonic()
            self.tokens = min(self.burst, self.tokens + (now - self.tlast) * self.rate)
            self.tlast = now
            if self.tokens >= n:
                self.tokens -= n
                return
            await asyncio.sleep((n - self.tokens) / self.rate)

    def describe(self) -> dict:
        d: dict = {}
        if self.delay_ms or self.jitter_ms:
            d["delay_ms"] = self.delay_ms
            if self.jitter_ms:
                d["jitter_ms"] = self.jitter_ms
                d["dist"] = self.dist
        if self.blackhole:
            d["blackhole"] = self.blackhole
        if self.refuse:
            d["refuse"] = True
        if self.stall_until > time.monotonic():
            d["stall_left_s"] = round(self.stall_until - time.monotonic(), 3)
        if self.stall_every:
            d["stall_every_s"] = self.stall_every
            d["stall_s"] = self.stall_dur
        if self.rate:
            d["bytes_per_s"] = self.rate
        if self.reset_p:
            d["reset_p"] = self.reset_p
            d["reset_interval_s"] = self.reset_interval
        return d


def _rst(writer: asyncio.StreamWriter | None) -> None:
    """Closes a stream with RST (SO_LINGER 0) instead of FIN."""
    if writer is None:
        return
    sock = writer.get_extra_info("socket")
    try:
        if sock is not None:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    except OSError:
        pass
    writer.transport.abort()


def _nodelay(writer: asyncio.StreamWriter) -> None:
    sock = writer.get_extra_info("socket")
    if sock is not None:
        try:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass


class Conn:
    _next = 0

    def __init__(self, dialer: int, target: int, cw, uw):
        Conn._next += 1
        self.id = Conn._next
        self.dialer, self.target = dialer, target
        self.cw, self.uw = cw, uw
        self.poisoned: set[tuple[int, int]] = set()
        self.dead = False

    @property
    def pair(self) -> frozenset:
        return frozenset((self.dialer, self.target))

    def reset(self) -> None:
        if self.dead:
            return
        self.dead = True
        _rst(self.cw)
        _rst(self.uw)


class Proxy:
    def __init__(self, cfg: dict, args):
        self.cfg = cfg
        self.args = args
        self.members = {int(m["id"]): m for m in cfg["members"]}
        self.ids = sorted(self.members)
        self.listen_host = cfg.get("listen_host", "127.0.0.1")
        self.links = {(i, j): LinkState(i, j) for i in self.ids for j in self.ids if i != j}
        self.conns: set[Conn] = set()
        self.rules: dict[int, Rule] = {}
        self.rule_seq = 0
        self.t0 = time.monotonic()
        self.timeline_t0: float | None = None
        self.timeline_task: asyncio.Task | None = None
        self.servers: list = []
        self.bypass_seen: set = set()
        os.makedirs(args.log_dir, exist_ok=True)
        self.ev_f = open(os.path.join(args.log_dir, "events.tsv"), "a", buffering=1)
        self.ct_f = open(os.path.join(args.log_dir, "counters.tsv"), "a", buffering=1)
        if self.ev_f.tell() == 0:
            self.ev_f.write("wall\tunix\tt_rel\tt_timeline\tsource\tlink\taction\tparams\n")
        if self.ct_f.tell() == 0:
            self.ct_f.write("wall\tunix\tt_rel\tlink\tbytes_total\tbytes_delta\tqueued\tdropped\tconns\tresets\tfaults\n")

    # -- logging -------------------------------------------------------------

    def log(self, source: str, link: str, action: str, params: dict | None = None) -> None:
        now = time.time()
        mono = time.monotonic()
        tl = f"{mono - self.timeline_t0:.3f}" if self.timeline_t0 is not None else "-"
        wall = datetime.datetime.fromtimestamp(now).isoformat(timespec="milliseconds")
        self.ev_f.write(
            f"{wall}\t{now:.3f}\t{mono - self.t0:.3f}\t{tl}\t{source}\t{link}\t{action}\t"
            f"{json.dumps(params or {}, sort_keys=True)}\n"
        )

    def write_counters(self) -> None:
        now = time.time()
        wall = datetime.datetime.fromtimestamp(now).isoformat(timespec="milliseconds")
        rel = time.monotonic() - self.t0
        for (i, j), l in sorted(self.links.items()):
            pair = frozenset((i, j))
            conns = sum(1 for c in self.conns if c.pair == pair and not c.dead)
            self.ct_f.write(
                f"{wall}\t{now:.3f}\t{rel:.3f}\t{l.name}\t{l.bytes}\t{l.bytes - l.bytes_last}\t"
                f"{l.queued}\t{l.dropped}\t{conns}\t{l.resets}\t{json.dumps(l.describe(), sort_keys=True)}\n"
            )
            l.bytes_last = l.bytes

    # -- faults --------------------------------------------------------------

    def refused(self, i: int, j: int) -> bool:
        return self.links[(i, j)].refuse or self.links[(j, i)].refuse

    def reset_pair(self, i: int, j: int, p: float, source: str, why: str) -> int:
        pair = frozenset((i, j))
        n = 0
        for c in list(self.conns):
            if c.pair == pair and not c.dead and random.random() < p:
                c.reset()
                n += 1
                self.links[(i, j)].resets += 1
                self.log(source, f"{c.dialer}->{c.target}", "conn_reset", {"conn": c.id, "why": why})
        return n

    def apply(self, ev: dict, source: str) -> dict:
        action = ev.get("action")
        spec = ev.get("link", "*")
        params = dict(ev.get("params") or {})
        for k, v in ev.items():
            if k not in ("t", "link", "action", "params", "note"):
                params.setdefault(k, v)
        if "note" in ev:
            params["note"] = ev["note"]
        links = parse_links(spec, self.ids)
        now = time.monotonic()
        if action == "partition_oneway":
            action = "blackhole"
        logged = dict(params)
        touched: set = set(links)
        rule_params = {k: v for k, v in params.items() if k != "note"}
        if action == "delay":
            if params.get("dist", "uniform") not in ("uniform", "normal"):
                raise ValueError("dist must be uniform or normal")
            float(params.get("ms", 0)), float(params.get("jitter_ms", 0))
        elif action in ("blackhole", "partition"):
            mode = params.get("mode", "hold" if action == "blackhole" else "drop")
            if mode not in ("hold", "drop"):
                raise ValueError("mode must be hold or drop")
            if action == "partition":
                pairs = {frozenset(k) for k in links}
                links = [(i, j) for pr in pairs for (i, j) in [tuple(pr), tuple(pr)[::-1]]]
                touched = set(links)
        elif action == "stall":
            float(params.get("duration_s", 0)), float(params.get("every_s", 0))
        elif action == "bandwidth":
            float(params.get("bytes_per_s", 0))
        if action in ("delay", "stall", "blackhole", "partition", "bandwidth") or (
                action == "reset" and float(params.get("interval_s", 0)) > 0):
            self.rule_seq += 1
            rule = Rule(self.rule_seq, action, spec, rule_params, links, now)
            self.rules[rule.id] = rule
            logged["rule"] = rule.id
        elif action == "reset":
            p = float(params.get("p", 1.0))
            done = set()
            for (i, j) in links:
                pr = frozenset((i, j))
                if pr not in done:
                    done.add(pr)
                    self.reset_pair(i, j, p, source, "reset")
        elif action == "heal":
            removed, narrowed = self.heal_rules(set(links))
            for r in removed:
                touched |= r.links
            logged["removed"] = [r.id for r in removed]
            if narrowed:
                logged["narrowed"] = [r.id for r in narrowed]
        elif action == "note":
            pass
        else:
            raise ValueError(f"unknown action {action!r}")
        self.recompute(touched, now, source)
        if action == "heal" and params.get("reset"):
            done = set()
            for (i, j) in links:
                pr = frozenset((i, j))
                if pr not in done:
                    done.add(pr)
                    self.reset_pair(i, j, 1.0, source, "heal_reset")
        self.log(source, spec, action, logged)
        out = {"ok": True, "links": [f"{i}->{j}" for i, j in links]}
        for k in ("rule", "removed", "narrowed"):
            if k in logged:
                out[k] = logged[k]
        return out

    def heal_rules(self, heal: set) -> tuple[list[Rule], list[Rule]]:
        """Removes the rules lying inside `heal`; on the links of `heal` that no removed rule
        covered, cuts those links out of the remaining rules. Returns (removed, narrowed)."""
        removed = [r for r in self.rules.values() if r.links <= heal]
        for r in removed:
            del self.rules[r.id]
        covered = set().union(*(r.links for r in removed)) if removed else set()
        cut = heal - covered
        narrowed = []
        for r in list(self.rules.values()):
            if r.links & cut:
                r.links -= cut
                narrowed.append(r)
                if not r.links:
                    del self.rules[r.id]
                    removed.append(r)
        narrowed = [r for r in narrowed if r.id in self.rules]
        return removed, narrowed

    def recompute(self, keys: set, now: float, source: str) -> None:
        """Re-derives the effective state of `keys` from the active rules, wakes their data
        paths, and resets connections whose dropped bytes are no longer being dropped."""
        rules = [self.rules[k] for k in sorted(self.rules)]
        for k in keys:
            self.links[k].recompute(rules, now)
            self.links[k].notify()
        for c in list(self.conns):
            if not c.dead and any(self.links[k].blackhole != "drop" for k in c.poisoned):
                c.reset()
                self.links[(c.dialer, c.target)].resets += 1
                self.log(source, f"{c.dialer}->{c.target}", "conn_reset", {"conn": c.id, "why": "heal_after_drop"})

    def heal_all(self, source: str) -> None:
        self.apply({"link": "*", "action": "heal"}, source)

    async def reset_loop(self) -> None:
        while True:
            await asyncio.sleep(0.02)
            now = time.monotonic()
            for (i, j), l in self.links.items():
                if l.reset_p > 0 and now >= l.reset_next:
                    l.reset_next += l.reset_interval
                    if l.reset_next < now:
                        l.reset_next = now + l.reset_interval
                    self.reset_pair(i, j, l.reset_p, "fault", "reset_interval")

    async def counter_loop(self) -> None:
        while True:
            await asyncio.sleep(self.args.counter_interval)
            self.write_counters()

    async def bypass_loop(self) -> None:
        real_ports = {int(m["p2p_port"]): mid for mid, m in self.members.items()}
        while True:
            await asyncio.sleep(self.args.bypass_interval)
            try:
                found = await asyncio.to_thread(bypass_scan, real_ports, {os.getpid()})
            except Exception as e:  # noqa: BLE001 - a failed scan is logged, never fatal
                self.log("bypass", "-", "bypass_scan_failed", {"error": str(e)})
                continue
            for b in found:
                key = (b["local"], b["peer"])
                if key not in self.bypass_seen:
                    self.bypass_seen.add(key)
                    self.log("bypass", f"?->{b['member']}", "BYPASS", b)

    # -- data path -----------------------------------------------------------

    async def pump(self, conn: Conn, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, link: LinkState):
        q: collections.deque = collections.deque()
        st = {"q": 0, "eof": False}
        data_ev = asyncio.Event()
        space_ev = asyncio.Event()
        space_ev.set()

        async def rd():
            last_due = 0.0
            try:
                while True:
                    data = await reader.read(CHUNK)
                    if not data:
                        break
                    due = max(time.monotonic() + link.sample_delay_s(), last_due)
                    last_due = due
                    q.append((due, data))
                    st["q"] += len(data)
                    link.queued += len(data)
                    data_ev.set()
                    if st["q"] >= QUEUE_CAP:
                        space_ev.clear()
                        await space_ev.wait()
            finally:
                st["eof"] = True
                data_ev.set()

        async def wr():
            while True:
                if not q:
                    if st["eof"]:
                        break
                    data_ev.clear()
                    await data_ev.wait()
                    continue
                due, data = q[0]
                now = time.monotonic()
                if due > now:
                    await asyncio.sleep(due - now)
                    continue
                if link.blackhole == "drop":
                    q.popleft()
                    st["q"] -= len(data)
                    link.queued -= len(data)
                    link.dropped += len(data)
                    conn.poisoned.add((link.src, link.dst))
                    space_ev.set()
                    continue
                if link.blackhole == "hold":
                    await link.wait_change(None)
                    continue
                end = link.stall_end(now)
                if end is not None:
                    await link.wait_change(end - now)
                    continue
                q.popleft()
                st["q"] -= len(data)
                link.queued -= len(data)
                space_ev.set()
                if not data:  # never forward an empty chunk (reader EOF is signalled by st["eof"])
                    link.empty_writes += 1
                    continue
                if link.rate > 0:
                    mv = memoryview(data)
                    while mv:
                        n = max(1, int(min(len(mv), link.burst)))
                        await link.take(n)
                        writer.write(mv[:n])
                        link.bytes += n
                        mv = mv[n:]
                        await writer.drain()
                else:
                    writer.write(data)
                    link.bytes += len(data)
                    await writer.drain()
            if writer.can_write_eof() and not writer.transport.is_closing():
                writer.write_eof()

        tr = asyncio.create_task(rd())
        tw = asyncio.create_task(wr())
        try:
            await asyncio.gather(tr, tw)
        except (ConnectionError, OSError, asyncio.IncompleteReadError):
            conn.reset()
        finally:
            for t in (tr, tw):
                t.cancel()
            link.queued -= st["q"]
            st["q"] = 0

    async def on_accept(self, i: int, j: int, reader, writer) -> None:
        _nodelay(writer)
        if self.refused(i, j):
            self.log("conn", f"{i}->{j}", "conn_refused", {})
            _rst(writer)
            return
        m = self.members[j]
        try:
            ur, uw = await asyncio.wait_for(
                asyncio.open_connection(m.get("host", "127.0.0.1"), int(m["p2p_port"]), limit=STREAM_LIMIT), 5
            )
        except (OSError, asyncio.TimeoutError) as e:
            self.log("conn", f"{i}->{j}", "upstream_failed", {"error": str(e)})
            _rst(writer)
            return
        _nodelay(uw)
        conn = Conn(i, j, writer, uw)
        self.conns.add(conn)
        self.log("conn", f"{i}->{j}", "conn_open", {"conn": conn.id})
        try:
            await asyncio.gather(
                self.pump(conn, reader, uw, self.links[(i, j)]),
                self.pump(conn, ur, writer, self.links[(j, i)]),
                return_exceptions=True,
            )
        finally:
            self.conns.discard(conn)
            if not conn.dead:
                conn.dead = True
                for w in (writer, uw):
                    try:
                        w.close()
                    except Exception:  # noqa: BLE001
                        pass
            self.log("conn", f"{i}->{j}", "conn_close", {"conn": conn.id})

    # -- timeline, control, reload -------------------------------------------

    def load_events(self, path: str, leg: str | None) -> list[dict]:
        with open(path) as f:
            doc = json.load(f)
        if isinstance(doc, dict):
            if "legs" in doc:
                if not leg:
                    raise ValueError(f"{path} has legs {sorted(doc['legs'])}; name one")
                doc = doc["legs"][leg]
            doc = doc.get("events", [])
        for ev in doc:
            parse_links(ev.get("link", "*"), self.ids)  # validate early
        return sorted(doc, key=lambda e: float(e.get("t", 0)))

    async def run_timeline(self, events: list[dict], label: str) -> None:
        self.timeline_t0 = time.monotonic()
        self.log("timeline", "-", "timeline_start", {"file": label, "events": len(events)})
        try:
            for ev in events:
                wait = self.timeline_t0 + float(ev.get("t", 0)) - time.monotonic()
                if wait > 0:
                    await asyncio.sleep(wait)
                try:
                    self.apply(ev, "timeline")
                except Exception as e:  # noqa: BLE001
                    self.log("timeline", str(ev.get("link")), "event_failed", {"error": str(e), "event": ev})
            self.log("timeline", "-", "timeline_end", {"file": label})
        except asyncio.CancelledError:
            self.log("timeline", "-", "timeline_cancelled", {"file": label})
            raise

    def start_timeline(self, path: str, leg: str | None) -> dict:
        events = self.load_events(path, leg)
        if self.timeline_task and not self.timeline_task.done():
            self.timeline_task.cancel()
        self.timeline_task = asyncio.create_task(self.run_timeline(events, f"{path}#{leg or ''}"))
        return {"ok": True, "events": len(events)}

    def reload(self) -> dict:
        path = self.args.faults_file
        if not path:
            return {"ok": False, "error": "no --faults-file"}
        with open(path) as f:
            doc = json.load(f)
        if isinstance(doc, dict):
            doc = doc.get("events", [])
        self.heal_all("reload")
        for ev in doc:
            self.apply(ev, "reload")
        return {"ok": True, "applied": len(doc)}

    def status(self) -> dict:
        return {
            "t_rel": round(time.monotonic() - self.t0, 3),
            "timeline_running": bool(self.timeline_task and not self.timeline_task.done()),
            "conns": [{"id": c.id, "dialer": c.dialer, "target": c.target} for c in self.conns if not c.dead],
            "links": {l.name: {"faults": l.describe(), "bytes": l.bytes, "queued": l.queued, "dropped": l.dropped,
                               "resets": l.resets, "empty_writes": l.empty_writes} for l in self.links.values()},
            "rules": [self.rules[k].describe() for k in sorted(self.rules)],
        }

    async def on_control(self, reader, writer) -> None:
        while True:
            line = await reader.readline()
            if not line:
                break
            try:
                req = json.loads(line)
                cmd = req.get("cmd", "apply")
                if cmd == "apply":
                    resp = self.apply(req, "ctl")
                elif cmd == "status":
                    resp = self.status()
                elif cmd == "timeline":
                    resp = self.start_timeline(req["file"], req.get("leg"))
                elif cmd == "stop_timeline":
                    if self.timeline_task:
                        self.timeline_task.cancel()
                    resp = {"ok": True}
                elif cmd == "reload":
                    resp = self.reload()
                elif cmd == "counters":
                    self.write_counters()
                    resp = {"ok": True}
                else:
                    resp = {"ok": False, "error": f"unknown cmd {cmd!r}"}
            except Exception as e:  # noqa: BLE001
                resp = {"ok": False, "error": str(e)}
            writer.write((json.dumps(resp) + "\n").encode())
            await writer.drain()
        writer.close()

    async def serve(self) -> None:
        loop = asyncio.get_running_loop()
        for i in self.ids:
            for j in self.ids:
                if i == j:
                    continue
                port = proxy_port(self.cfg, i, j)
                srv = await asyncio.start_server(
                    lambda r, w, i=i, j=j: self.on_accept(i, j, r, w),
                    self.listen_host, port, reuse_address=True, limit=STREAM_LIMIT,
                )
                self.servers.append(srv)
        ctl = self.args.control or os.path.join(self.args.log_dir, "ctl.sock")
        if os.path.exists(ctl):
            os.unlink(ctl)
        self.servers.append(await asyncio.start_unix_server(self.on_control, ctl))
        with open(os.path.join(self.args.log_dir, "proxy.pid"), "w") as f:
            f.write(f"{os.getpid()}\n")
        mapping = {f"{i}->{j}": proxy_port(self.cfg, i, j) for i in self.ids for j in self.ids if i != j}
        self.log("proxy", "*", "start", {"pid": os.getpid(), "ports": mapping, "control": ctl})
        stop = asyncio.Event()
        loop.add_signal_handler(signal.SIGHUP, lambda: self._safe_reload())
        loop.add_signal_handler(signal.SIGTERM, stop.set)
        loop.add_signal_handler(signal.SIGINT, stop.set)
        tasks = [asyncio.create_task(self.reset_loop()), asyncio.create_task(self.counter_loop())]
        if self.args.bypass_interval > 0:
            tasks.append(asyncio.create_task(self.bypass_loop()))
        if self.args.faults_file and os.path.exists(self.args.faults_file):
            self._safe_reload()
        if self.args.timeline:
            self.start_timeline(self.args.timeline, self.args.leg)
        print(f"netfault: {len(mapping)} links, control {ctl}, logs {self.args.log_dir}", flush=True)
        await stop.wait()
        self.write_counters()
        self.log("proxy", "*", "stop", {})
        for t in tasks:
            t.cancel()
        for s in self.servers:
            s.close()
        for c in list(self.conns):
            c.reset()

    def _safe_reload(self) -> None:
        try:
            r = self.reload()
        except Exception as e:  # noqa: BLE001
            r = {"ok": False, "error": str(e)}
        self.log("reload", "*", "reload_result", r)


# -- bypass detection ----------------------------------------------------------

_SS_RE = re.compile(r"^\S+\s+\S+\s+(\S+):(\d+)\s+(\S+):(\d+)(?:\s+(.*))?$")


def bypass_scan(real_ports: dict[int, int], proxy_pids: set[int]) -> list[dict]:
    """Established TCP sockets that dial a member's real p2p port from any process
    but the proxy: the dialer side of a connection that skipped the proxy."""
    out = subprocess.run(["ss", "-tnpH", "state", "established"], capture_output=True, text=True, check=True).stdout
    found = []
    for line in out.splitlines():
        m = _SS_RE.match(line.strip())
        if not m:
            continue
        laddr, lport, paddr, pport, users = m.groups()
        pport = int(pport)
        if pport not in real_ports:
            continue
        pids = {int(p) for p in re.findall(r"pid=(\d+)", users or "")}
        if pids & proxy_pids:
            continue
        found.append({
            "member": real_ports[pport], "local": f"{laddr}:{lport}", "peer": f"{paddr}:{pport}",
            "pids": sorted(pids), "users": (users or "").strip(),
        })
    return found


# -- CLI -----------------------------------------------------------------------


def cmd_run(args) -> int:
    cfg = load_config(args.config)
    if args.log_dir is None:
        args.log_dir = cfg.get("log_dir", "netfault-logs")
    if args.counter_interval is None:
        args.counter_interval = float(cfg.get("counter_interval_s", 10))
    asyncio.run(Proxy(cfg, args).serve())
    return 0


def cmd_ctl(args) -> int:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.connect(args.control)
    payload = args.json
    if payload in ("status", "reload", "counters", "stop_timeline"):
        payload = json.dumps({"cmd": payload})
    s.sendall(payload.encode() + b"\n")
    buf = b""
    while not buf.endswith(b"\n"):
        chunk = s.recv(65536)
        if not chunk:
            break
        buf += chunk
    print(buf.decode().strip())
    return 0 if json.loads(buf).get("ok", True) else 1


def listening_ports() -> set[int]:
    out = subprocess.run(["ss", "-ltnH"], capture_output=True, text=True, check=True).stdout
    ports = set()
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 4:
            try:
                ports.add(int(parts[3].rsplit(":", 1)[1]))
            except ValueError:
                pass
    return ports


def cmd_ports(args) -> int:
    cfg = load_config(args.config)
    ids = sorted(int(m["id"]) for m in cfg["members"])
    busy = listening_ports()
    bad = 0
    print("link\tproxy_port\tforwards_to\tstatus")
    for i in ids:
        for j in ids:
            if i == j:
                continue
            p = proxy_port(cfg, i, j)
            m = next(x for x in cfg["members"] if int(x["id"]) == j)
            st = "BUSY" if p in busy else "free"
            bad += p in busy
            print(f"{i}->{j}\t{p}\t{m.get('host', '127.0.0.1')}:{m['p2p_port']}\t{st}")
    if bad:
        print(f"{bad} proxy port(s) already listening (proxy running, or a collision)", file=sys.stderr)
    return 1 if bad else 0


def cmd_peers(args) -> int:
    cfg = load_config(args.config)
    host = cfg.get("listen_host", "127.0.0.1")
    for m in cfg["members"]:
        i = int(m["id"])
        addrs = [
            f"/ip4/{host}/tcp/{proxy_port(cfg, i, int(o['id']))}/p2p/{o['peer_id']}"
            for o in cfg["members"] if int(o["id"]) != i
        ]
        client = m.get("client", "rs")
        if client == "gov5":
            line = "--p2p.no-discovery " + " ".join(f"--p2p.peer {a}" for a in addrs)
        elif client == "n42-26":
            line = "N42_TRUSTED_PEERS=" + ",".join(addrs)
        else:
            line = " ".join(f"--peer {a}" for a in addrs)
        print(f"# member {i} ({client})\n{line}")
    return 0


def cmd_bypass(args) -> int:
    cfg = load_config(args.config)
    real = {int(m["p2p_port"]): int(m["id"]) for m in cfg["members"]}
    pids = set(args.proxy_pid or [])
    pidfile = os.path.join(args.log_dir or cfg.get("log_dir", "netfault-logs"), "proxy.pid")
    if not pids and os.path.exists(pidfile):
        pids.add(int(open(pidfile).read().strip()))
    found = bypass_scan(real, pids)
    for b in found:
        print(f"BYPASS member {b['member']}: {b['local']} -> {b['peer']} {b['users']}")
    if not found:
        print("clean: every connection to a member's p2p port comes from the proxy")
    return 1 if found else 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="sub", required=True)
    r = sub.add_parser("run", help="run the proxy")
    r.add_argument("--config", required=True)
    r.add_argument("--log-dir")
    r.add_argument("--control", help="control socket path (default <log-dir>/ctl.sock)")
    r.add_argument("--timeline", help="start this timeline at startup")
    r.add_argument("--leg", help="leg name inside a multi-leg timeline file")
    r.add_argument("--faults-file", help="declarative fault state, applied on start and on SIGHUP")
    r.add_argument("--counter-interval", type=float)
    r.add_argument("--bypass-interval", type=float, default=10.0, help="seconds between bypass scans (0 = off)")
    c = sub.add_parser("ctl", help="send one control command")
    c.add_argument("control")
    c.add_argument("json", help='JSON line, e.g. \'{"link":"0->1","action":"delay","ms":50}\', or status|reload|counters')
    p = sub.add_parser("ports", help="print the port map and check it against ss -ltn")
    p.add_argument("--config", required=True)
    q = sub.add_parser("peers", help="print each member's static peer arguments through the proxy")
    q.add_argument("--config", required=True)
    b = sub.add_parser("bypass-check", help="find connections to a member's real port not made by the proxy")
    b.add_argument("--config", required=True)
    b.add_argument("--log-dir")
    b.add_argument("--proxy-pid", type=int, action="append")
    args = ap.parse_args()
    return {"run": cmd_run, "ctl": cmd_ctl, "ports": cmd_ports, "peers": cmd_peers, "bypass-check": cmd_bypass}[
        args.sub](args)


if __name__ == "__main__":
    sys.exit(main())
