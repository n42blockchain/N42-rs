#!/usr/bin/env python3
"""mxevm leg B: scattered views, one case per call (run with `python3 -I`).

usage: mxevm-legb.py <round dir> <case name> <S epoch> <X1> <X2> <X3> --own "<members this runner restarts>"
                     --ports "<rpc port of member 0> ... <member 4>" --base-ms 24000 --tool <profile1-round.sh>

Fixed schedule from S (every client acts on its own members at these times; this runner acts on --own only):
  S+0    SIGKILL X1                      (4 live, the fleet commits, views move on; X1 keeps its journal at v1)
  S+60   SIGKILL X2                      (3 live: no quorum, the fleet stalls; X2 at v2)
  S+110  restart X1 (stored v1)          -> a 50 s stall (about two timeouts); quorum restored: recovery R1
  S+200  SIGKILL X3                      (X2 still down: stall again; X3 at v3 > v2)
  S+250  restart X2 (stored v2) and X3 (stored v3) together -> quorum restored: recovery R2
For every restarted member the leg records its stored view (rs: "restored view=N") and the fleet view at that moment
(the view in the head block's header, and the latest view an rs member still running logged); the other clients
report theirs.
X1, X2 and X3 come back at three different stored views. Journals stay intact (SIGKILL only, datadirs kept): no
vote floor is needed.

J bound (n42-58, 2026-11-30): the first new commit comes at most 3 base timeouts after the last restarted member is
up (72 s at baseTimeoutMs 24000; scaled by the genesis). "Up" = its RPC answers eth_blockNumber after the scheduled
restart. A new commit = the highest head over the five RPCs grows past its value at that moment. Applied at R1 and
at R2. No new commit within 600 s of a restart = STALL (fails the round). Also: all five heads within 2 of the
fleet head within 120 s after R2's last member is up.
Every rs restart is followed by mxevm-envcheck.sh on both processes.
Appends to <round dir>/legs.log, writes leg-<case>.json; exit 0 PASS, 1 FAIL, 3 STALL, 5 N42_* env violation.
"""
import argparse, glob, json, os, re, signal, subprocess, sys, time, urllib.request

ANSI = re.compile(r"\x1b\[[0-9;]*m")


def now():
    return time.time()


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("rd"); ap.add_argument("case"); ap.add_argument("S", type=float)
    ap.add_argument("X", type=int, nargs=3)
    ap.add_argument("--own", default="1 2"); ap.add_argument("--ports", required=True)
    ap.add_argument("--base-ms", type=int, default=24000); ap.add_argument("--tool", required=True)
    ap.add_argument("--stall-s", type=int, default=600)
    a = ap.parse_args()
    RD, S = a.rd, a.S
    own = [int(x) for x in a.own.split()]
    ports = [int(p) for p in a.ports.split()]
    X1, X2, X3 = a.X
    J = 3 * a.base_ms / 1000.0
    logf = open(os.path.join(RD, "legs.log"), "a")

    def log(m):
        line = f"{time.strftime('%H:%M:%S')} leg {a.case}: {m}"
        print(line, flush=True); logf.write(line + "\n"); logf.flush()

    def height(i):
        try:
            r = urllib.request.Request(f"http://127.0.0.1:{ports[i]}", json.dumps(
                {"jsonrpc": "2.0", "id": 1, "method": "eth_blockNumber", "params": []}).encode(), {"content-type": "application/json"})
            return int(json.load(urllib.request.urlopen(r, timeout=2))["result"], 16)
        except Exception:
            return None

    def fleet():
        hs = [height(i) for i in range(len(ports))]
        return hs, max([h for h in hs if h is not None] or [-1])

    bin_dir = os.environ["P1_BIN"]

    def procs(i):
        pat = f"^{bin_dir}/(n42 node|examples/h2_validator) --datadir {RD}/m{i}/"
        out = subprocess.run(["pgrep", "-f", pat], capture_output=True, text=True).stdout.split()
        return [int(p) for p in out if int(p) != os.getpid()]

    def kill(i):
        if i not in own:
            log(f"member {i}: SIGKILL by its own client at S+{now() - S:.0f}"); return
        ps = procs(i)
        for p in ps:
            try:
                os.kill(p, signal.SIGKILL)
            except ProcessLookupError:
                pass
        for _ in range(100):
            if not procs(i):
                break
            time.sleep(0.1)
        log(f"member {i}: SIGKILLed pids {ps} at S+{now() - S:.1f}, heights {fleet()[0]}")

    def restart(i):
        if i not in own:
            log(f"member {i}: restarted by its own client at S+{now() - S:.0f}"); return
        peers = open(os.path.join(RD, f"peers-m{i}.txt")).read().split() if os.path.exists(os.path.join(RD, f"peers-m{i}.txt")) else []
        env = dict(os.environ, P1_MEMBERS=str(i), P1_MEMBERS_ALL=os.environ.get("MXE_RS_ALL", os.environ.get("P1_MEMBERS_ALL", "")),
                   P1_EXTRA_PEERS=" ".join(peers), P1_EXTRA_ENV="")
        r = subprocess.run(["bash", a.tool, "up"], env=env, capture_output=True, text=True)
        log(f"member {i}: restarted at S+{now() - S:.1f}: {(r.stdout + r.stderr).strip().splitlines()[-1:]}")
        ps = procs(i)
        e = subprocess.run(["bash", os.path.join(os.path.dirname(os.path.abspath(__file__)), "mxevm-envcheck.sh"), "rs"]
                           + [str(p) for p in ps], capture_output=True, text=True)
        log(f"member {i}: {e.stdout.strip().splitlines()[-1:] if e.stdout else e.stderr.strip()[:200]}")
        if e.returncode != 0 or len(ps) != 2:
            log(f"member {i}: N42_* env check failed (rc {e.returncode}, {len(ps)} processes): stop"); env_bad.append(i)

    def at(t):
        while now() < S + t:
            time.sleep(0.2)

    def recover(name, members, t_restart):
        """Wait for every member of `members` to answer, then for the fleet head to grow."""
        up = {}
        while len(up) < len(members) and now() < S + t_restart + a.stall_s:
            for i in members:
                if i not in up and height(i) is not None:
                    up[i] = now()
            time.sleep(0.5)
        if len(up) < len(members):
            log(f"{name}: member(s) {[i for i in members if i not in up]} never answered within {a.stall_s} s: STALL")
            return {"verdict": "STALL", "up": up}
        t_up = max(up.values()); _, h_up = fleet()
        while now() < t_up + a.stall_s:
            hs, h = fleet()
            if h > h_up:
                dt = now() - t_up
                v = "PASS" if dt <= J else "FAIL"
                log(f"{name}: members {members} up at S+{t_up - S:.1f} (head {h_up}); first new commit {h} at +{dt:.1f} s "
                    f"after the last one is up (J bound 3 x base = {J:.0f} s): {v}; heights {hs}")
                return {"verdict": v, "up": {str(k): round(v_ - S, 1) for k, v_ in up.items()}, "head_up": h_up,
                        "first_commit_after_up_s": round(dt, 1), "since_restart_s": round(now() - S - t_restart, 1)}
            time.sleep(0.5)
        log(f"{name}: NO new commit within {a.stall_s} s of the last member up (head {h_up}): STALL")
        return {"verdict": "STALL", "up": up, "head_up": h_up}

    def restored_view(i):
        if i not in own:
            return "client report"
        best = None
        for f in sorted(glob.glob(os.path.join(RD, f"m{i}", "v.log"))):
            for l in open(f, errors="replace"):
                m = re.search(r"restored view=(\d+)", ANSI.sub("", l))
                if m:
                    best = int(m.group(1))
        return best

    def fleet_view():
        hv = None
        for i in range(len(ports)):
            try:
                r = urllib.request.Request(f"http://127.0.0.1:{ports[i]}", json.dumps({"jsonrpc": "2.0", "id": 1,
                    "method": "eth_getBlockByNumber", "params": ["latest", False]}).encode(), {"content-type": "application/json"})
                ex = bytes.fromhex(json.load(urllib.request.urlopen(r, timeout=2))["result"]["extraData"][2:])
                if ex[:4] == b"N42H":
                    hv = max(hv or 0, int.from_bytes(ex[4:12], "little"))
            except Exception:
                pass
        lv = None
        for i in own:
            if not procs(i):
                continue
            try:
                with open(os.path.join(RD, f"m{i}", "v.log"), "rb") as f:
                    f.seek(max(0, os.path.getsize(f.name) - 200000)); tail = ANSI.sub("", f.read().decode(errors="replace"))
                vs = [int(x) for x in re.findall(r"\bview=(\d+)", tail)]
                if vs:
                    lv = max(lv or 0, max(vs))
            except Exception:
                pass
        v = {"head_block_view": hv, "rs_logged_view": lv, "t": round(now() - S, 1)}
        log(f"fleet view now: {v}")
        return v

    log(f"start: X1={X1} X2={X2} X3={X3}, own {own}, heights {fleet()[0]}, J bound {J:.0f} s, stall {a.stall_s} s")
    d = {"case": a.case, "S": S, "X": a.X, "J_bound_s": J}
    d["views"] = {}
    env_bad = []
    at(0); kill(X1)
    at(60); kill(X2)
    at(110); d["views"][f"{X1}@110"] = fleet_view(); restart(X1)
    d["R1"] = recover("R1 (X1 restores quorum)", [X1], 110)
    if d["R1"]["verdict"] == "STALL":
        d["verdict"] = "STALL"
    else:
        at(200); kill(X3)
        at(250); fv = fleet_view(); d["views"][f"{X2}@250"] = fv; d["views"][f"{X3}@250"] = fv; restart(X2); restart(X3)
        d["R2"] = recover("R2 (X2 and X3 back; X2 restores quorum)", [X2, X3], 250)
        if d["R2"]["verdict"] != "STALL":
            t0 = now(); ok = False
            while now() < t0 + 120:
                hs, h = fleet()
                if all(x is not None and x >= h - 2 for x in hs):
                    ok = True; break
                time.sleep(1)
            d["all_at_head"] = {"ok": ok, "heights": fleet()[0], "after_s": round(now() - t0, 1)}
            log(f"all five within 2 of the fleet head: {ok} after {now() - t0:.0f} s, heights {fleet()[0]}")
        d["restored_views"] = {str(i): restored_view(i) for i in a.X}
        log(f"stored view at restart (rs 'restored view=N'; others per client report): {d['restored_views']}; "
            f"fleet view at each restart: {d['views']}")
        vs = [d["R1"]["verdict"], d["R2"]["verdict"]]
        d["verdict"] = "STALL" if "STALL" in vs else "PASS" if vs == ["PASS", "PASS"] and d.get("all_at_head", {}).get("ok") else "FAIL"
    if env_bad:
        d["env_violation"] = env_bad
    json.dump(d, open(os.path.join(RD, f"leg-{a.case}.json"), "w"), indent=1)
    log(f"== {d['verdict']}" + (f" (N42_* env violation on {env_bad})" if env_bad else ""))
    sys.exit(5 if env_bad else {"PASS": 0, "FAIL": 1, "STALL": 3}[d["verdict"]])


if __name__ == "__main__":
    main()
