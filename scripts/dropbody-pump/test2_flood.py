#!/usr/bin/env python3
"""Test 2 (consensus-message flood from one peer) on a running dropbody-pump devnet.

Usage: python3 -I test2_flood.py <DB_ROOT> <pump_flood binary> [rate=5000] [flood_s=60] [kinds=timeout,vote]

DB_FLOOD_MODE=member: the Byzantine-member case. After warm-up member 3 (validator and EL) is stopped
and the flooder runs with member 3's node key (`--node-key m3/node.key`), so the flood arrives over a
MEMBER connection at members 0-2, as a gov5 / n42-26 member relaying what it cannot verify would.
DB_FLOOD_TARGET=relay: the flooder dials only the operator relay r4 (devnet.sh DB_RELAY=1), where
outsiders attach under flood fix phase 1; the validators' commits are measured as before.
DB_FLOOD_WINDOWS=flood: the flood window only (rate sweeps); default baseline,flood,after.

Flood-guard metrics per window (all members): "Send Queue full" lines split into own publishes
(rpc=Publish) and forwards (rpc=Forward); flood messages accepted (= forwarded) by a member (votes and
timeouts from the flooder's propagation source with verdict accept; main logs votes only); when each
member disconnected the flooder (from FLOOD START); the guard's last counter line per member.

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
MODE = os.environ.get("DB_FLOOD_MODE", "nonmember")
O = int(os.environ.get("DB_PORT_OFFSET", "0"))
WINDOWS = os.environ.get("DB_FLOOD_WINDOWS", "baseline,flood,after").split(",")
DEVNET = os.path.join(os.path.dirname(os.path.abspath(__file__)), "devnet.sh")
TS = re.compile(r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d+)Z")
ANSI = re.compile(r"\x1b\[[0-9;]*m")
OUT = open(os.path.join(R, "test2.out"), "a")
CPUS = os.environ.get("DB_CPUS", "0-98,100-226,228-255")


def log(msg):
    line = f"{time.strftime('%H:%M:%S', time.gmtime())}Z {msg}"
    print(line, flush=True)
    OUT.write(line + "\n")
    OUT.flush()


def rpc(i, method, params):
    req = urllib.request.Request(f"http://127.0.0.1:{36200 + O + i}",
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


def flood_info():
    """The last run's flooder peer id and FLOOD START unix ms, from flood.out."""
    pid, start = None, None
    try:
        for l in open(os.path.join(R, "flood.out")).read().splitlines():
            m = re.match(r"flood: peer id (\S+)", l)
            if m:
                pid, start = m.group(1), None
            m = re.match(r"FLOOD START unix_ms=(\d+)", l)
            if m:
                start = int(m.group(1))
    except OSError:
        pass
    return pid, start


def unix_ms_of(line):
    import datetime
    m = TS.match(line)
    if not m:
        return None
    stamp = m.group(1)[:26]
    return int(datetime.datetime.strptime(stamp, "%Y-%m-%dT%H:%M:%S.%f").replace(
        tzinfo=datetime.timezone.utc).timestamp() * 1000)


MEMBERS_OF_WINDOW = range(3) if MODE == "member" else range(4)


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
    end_sizes = [size(i) for i in range(4)]
    minutes = (time.time() - t0) / 60
    growth = [round((end_sizes[i] - pos[i]) / 1e6 / minutes, 3) for i in range(4)]
    if proc is not None:
        try:
            proc.wait(timeout=30)
        except subprocess.TimeoutExpired:
            os.killpg(proc.pid, 15)
            proc.wait(timeout=10)
    commits = timeouts = 0
    poll, verify, qmax, fprop = [], [], [], []
    flooder, fstart = flood_info() if proc is not None else (None, None)
    if MODE == "member" and proc is not None:
        flooder = open(os.path.join(R, "m3", "peer-id")).read().strip()
    q_publish = q_forward = flood_accept = slow_member = 0
    cut = {}
    guard_last = {}
    for i in range(4):
        if MODE == "member" and i == 3:
            continue
        for l in lines(i, pos[i]):
            if "Send Queue full" in l:
                if "rpc=Publish" in l:
                    q_publish += 1
                elif "rpc=Forward" in l:
                    q_forward += 1
            if flooder and f"propagation_source={flooder}" in l and 'verdict="accept"' in l:
                flood_accept += 1
            if "slow peer: gossip could not be queued" in l and "member=true" in l:
                slow_member += 1
            if flooder and "disconnected, blacklisted and blocked" in l and flooder in l and i not in cut:
                at = unix_ms_of(l)
                cut[i] = None if at is None or fstart is None else round((at - fstart) / 1000, 2)
            if "consensus gossip verify" in l:
                guard_last[i] = l.split("consensus gossip verify", 1)[-1].strip()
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
    flood_60 = None
    if proc is not None and fstart is not None and samples:
        # Blocks the lowest layer gained in the first 60 s after FLOOD START.
        t_rel = fstart / 1000 - t0
        inside = [min(h for h in hs if h is not None) for (t, hs) in samples if t_rel <= t <= t_rel + 60]
        flood_60 = (inside[-1] - inside[0]) if len(inside) > 1 else None
    log(f"GUARD {name}: mode {MODE}; flooder {flooder}; Send Queue full own-publish {q_publish} forward {q_forward}; "
        f"slow-peer warnings towards members {slow_member}; flood messages accepted/forwarded by members {flood_accept}; "
        f"flooder disconnected after (s, per member) {cut}; lowest-layer blocks in the first 60 s of the flood {flood_60}; "
        f"log growth MB/min per member {growth} (limit 1.0: {'ok' if max(growth[i] for i in MEMBERS_OF_WINDOW) < 1.0 else 'OVER'})")
    for i, g in sorted(guard_last.items()):
        log(f"  m{i} guard: {g}")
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
MEMBERS = range(4)
if MODE == "member":
    subprocess.run(["bash", DEVNET, "stop", "3"], check=True,
                   env={**os.environ, "DB_ROOT": R, "DB_BIN": os.environ.get("DB_BIN", "")})
    MEMBERS = range(3)
    log("member mode: m3 stopped; the flooder uses m3's node key")
genesis = rpc(0, "eth_getBlockByNumber", ["0x0", False])["hash"]
chain_id = str(json.load(open(os.path.join(R, "genesis.json")))["config"]["chainId"])
peers = []
for i in MEMBERS:
    pid = open(os.path.join(R, f"m{i}", "peer-id")).read().strip()
    peers += ["--peer", f"/ip4/127.0.0.1/tcp/{36100 + O + i}/p2p/{pid}"]
if os.environ.get("DB_FLOOD_TARGET") == "relay":
    # Flood fix phase 1: outsiders attach to the operator's relay (devnet.sh DB_RELAY=1), not to a
    # validator; the flood goes to the relay only.
    pid = open(os.path.join(R, "r4", "peer-id")).read().strip()
    peers = ["--peer", f"/ip4/127.0.0.1/tcp/{36104 + O}/p2p/{pid}"]


def start_flood():
    cmd = ["taskset", "-c", CPUS, FLOOD, "--chain-id", chain_id, "--genesis", genesis, "--validators", "4",
           *peers, "--rpc", f"127.0.0.1:{36200 + O}", "--rate", str(RATE), "--duration", str(SECS),
           "--warmup", "0", "--kinds", KINDS]
    if MODE == "member":
        cmd += ["--node-key", os.path.join(R, "m3", "node.key")]
    log(f"flood: {' '.join(cmd)}")
    f = open(os.path.join(R, "flood.out"), "a")
    return subprocess.Popen(cmd, stdout=f, stderr=subprocess.STDOUT, start_new_session=True)


if "baseline" in WINDOWS:
    window("baseline", SECS)
window("flood", SECS + 5, during=start_flood)
if "after" in WINDOWS:
    window("after", SECS)
for l in open(os.path.join(R, "flood.out")).read().splitlines():
    if l.startswith(("FLOOD", "flood: self-check", "flood: peer")) or "connected" in l:
        log(f"  {l}")
