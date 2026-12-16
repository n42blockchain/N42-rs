#!/usr/bin/env python3
"""Test 2 (consensus-message flood from one peer) on a running dropbody-pump devnet.

Usage: python3 -I test2_flood.py <DB_ROOT> <pump_flood binary> [rate=5000] [flood_s=60] [kinds=timeout,vote]

Three windows of equal length: baseline, flood, after. The flooder is ONE libp2p peer that dials
every member's real port and publishes, on gov5's native consensus topic, Timeouts and Votes for
the current view (and the next few) that decode and pass the profile-1 gossip verdict but carry
signatures that verify for nobody. Per window: views committed (COMMIT lines of member 0), the
chain's height delta, view-timeout lines on all members, the longest stretch without a new block
on the lowest layer, and the per-commit timing fields the validator already logs
(gossip_poll_us, verify_us, inbound_queue_max, follower proposal arrival).
"""
import json, os, re, subprocess, sys, time, urllib.request

R, FLOOD = sys.argv[1], sys.argv[2]
RATE = int(sys.argv[3]) if len(sys.argv) > 3 else 5000
SECS = int(sys.argv[4]) if len(sys.argv) > 4 else 60
KINDS = sys.argv[5] if len(sys.argv) > 5 else "timeout,vote"
ANSI = re.compile(r"\x1b\[[0-9;]*m")
OUT = open(os.path.join(R, "test2.out"), "a")
CPUS = os.environ.get("DB_CPUS", "0-98,100-226,228-255")


def log(msg):
    line = f"{time.strftime('%H:%M:%S', time.gmtime())}Z {msg}"
    print(line, flush=True)
    OUT.write(line + "\n")
    OUT.flush()


def rpc(i, method, params):
    req = urllib.request.Request(f"http://127.0.0.1:{36200 + i}",
                                 json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode(),
                                 {"content-type": "application/json"})
    return json.load(urllib.request.urlopen(req, timeout=2))["result"]


def heights():
    out = []
    for i in range(4):
        try:
            out.append(int(rpc(i, "eth_blockNumber", []), 16))
        except Exception:  # noqa: BLE001
            out.append(None)
    return out


def size(i):
    return os.path.getsize(os.path.join(R, f"m{i}", "v.log"))


def lines(i, start, end=None):
    with open(os.path.join(R, f"m{i}", "v.log"), "rb") as f:
        f.seek(start)
        data = f.read() if end is None else f.read(end - start)
    return [ANSI.sub("", l) for l in data.decode("utf-8", "replace").splitlines()]


def window(name, secs, during=None):
    pos = [size(i) for i in range(4)]
    h0 = heights()
    t0 = time.time()
    last_h, last_change, longest = min(h for h in h0 if h is not None), t0, 0.0
    samples = []
    proc = during() if during else None
    while time.time() - t0 < secs:
        time.sleep(0.25)
        hs = heights()
        low = min((h for h in hs if h is not None), default=last_h)
        now = time.time()
        if low > last_h:
            longest = max(longest, now - last_change)
            last_h, last_change = low, now
        samples.append((round(now - t0, 2), hs))
    longest = max(longest, time.time() - last_change)
    h1 = heights()
    if proc is not None:
        try:
            proc.wait(timeout=30)
        except subprocess.TimeoutExpired:
            os.killpg(proc.pid, 15)
            proc.wait(timeout=10)
    commits = timeouts = 0
    poll, verify, qmax, fprop = [], [], [], []
    for i in range(4):
        for l in lines(i, pos[i]):
            if i == 0 and l.startswith("COMMIT view="):
                commits += 1
            if "view timed out" in l:
                timeouts += 1
            m = re.search(r"gossip_poll_us=(\d+)", l)
            if m:
                poll.append(int(m.group(1)))
            m = re.search(r"verify_us=(\d+)", l)
            if m:
                verify.append(int(m.group(1)))
            m = re.search(r"inbound_queue_max=(\d+)", l)
            if m:
                qmax.append(int(m.group(1)))
            m = re.search(r"follower proposal=@(\d+)ms", l)
            if m:
                fprop.append(int(m.group(1)))
    mx = lambda xs: max(xs) if xs else None  # noqa: E731
    log(f"WINDOW {name} {secs}s: views committed (m0 COMMIT lines) {commits}; heights {h0} -> {h1}; "
        f"timeout lines (all members) {timeouts}; longest stall of the lowest layer {longest:.2f}s; "
        f"max gossip_poll_us {mx(poll)} (per-commit, n={len(poll)}); max verify_us {mx(verify)}; "
        f"max inbound_queue_max {mx(qmax)}; follower proposal arrival max {mx(fprop)} ms")
    with open(os.path.join(R, f"test2-{name}.samples.json"), "w") as f:
        json.dump(samples, f)
    return commits, timeouts, longest


hs = heights()
t = time.time()
while not (all(h is not None and h >= 6 for h in hs) and max(hs) - min(hs) <= 1):
    if time.time() - t > 300:
        log(f"warm-up failed {hs}")
        sys.exit(1)
    time.sleep(1)
    hs = heights()
log(f"warm: {hs}")
genesis = rpc(0, "eth_getBlockByNumber", ["0x0", False])["hash"]
chain_id = str(json.load(open(os.path.join(R, "genesis.json")))["config"]["chainId"])
peers = []
for i in range(4):
    pid = open(os.path.join(R, f"m{i}", "peer-id")).read().strip()
    peers += ["--peer", f"/ip4/127.0.0.1/tcp/{36100 + i}/p2p/{pid}"]


def start_flood():
    cmd = ["taskset", "-c", CPUS, FLOOD, "--chain-id", chain_id, "--genesis", genesis, "--validators", "4",
           *peers, "--rpc", "127.0.0.1:36200", "--rate", str(RATE), "--duration", str(SECS),
           "--warmup", "0", "--kinds", KINDS]
    log(f"flood: {' '.join(cmd)}")
    f = open(os.path.join(R, "flood.out"), "a")
    return subprocess.Popen(cmd, stdout=f, stderr=subprocess.STDOUT, start_new_session=True)


window("baseline", SECS)
window("flood", SECS + 5, during=start_flood)
window("after", SECS)
for l in open(os.path.join(R, "flood.out")).read().splitlines():
    if l.startswith(("FLOOD", "flood: self-check", "flood: peer")) or "connected" in l:
        log(f"  {l}")
