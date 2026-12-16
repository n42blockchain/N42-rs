#!/usr/bin/env python3
"""Test 1 (drop one body) on a running dropbody-pump devnet (devnet.sh up).

Usage: python3 -I test1_drop_body.py <DB_ROOT> <devnet.sh> [victim=3] [window_s=8.0] [wait_s=120]

1. Waits for a COMMIT line of view V on member 0 such that neither V+1 nor V+2 is led by the
   victim (leader(v) = v mod 4), then drops every byte towards the victim (netfault
   `blackhole drop *->victim`) for one block interval and heals. A drop resets the victim's
   connections on heal (the stream lost bytes), so the victim redials: that reconnect is part of
   the fault and is reported.
2. Polls the four execution layers every 0.25 s: recovered = victim height >= the lowest other
   height, with the chain still advancing. Gives up after wait_s.
3. Then a plain restart of the same victim (validator + EL, own datadirs, own journal): the
   journal's highest signed views before the start, the time to reach the head, the first vote
   and the first commit vote after the restart.
"""
import json, os, re, socket, subprocess, sys, time, urllib.request

R, DEVNET = sys.argv[1], sys.argv[2]
VICTIM = int(sys.argv[3]) if len(sys.argv) > 3 else 3
WINDOW = float(sys.argv[4]) if len(sys.argv) > 4 else 8.0
WAIT = float(sys.argv[5]) if len(sys.argv) > 5 else 120.0
ANSI = re.compile(r"\x1b\[[0-9;]*m")
VOTELOG = "/data/n42-build/audit-notes/devnet/mxup-votelog.py"
OUT = open(os.path.join(R, "test1.out"), "a")


def log(msg):
    line = f"{time.strftime('%H:%M:%S', time.gmtime())}.{int(time.time() * 1000) % 1000:03d}Z {msg}"
    print(line, flush=True)
    OUT.write(line + "\n")
    OUT.flush()


def rpc(i, method, params):
    req = urllib.request.Request(f"http://127.0.0.1:{36200 + i}",
                                 json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode(),
                                 {"content-type": "application/json"})
    return json.load(urllib.request.urlopen(req, timeout=2))["result"]


def height(i):
    try:
        return int(rpc(i, "eth_blockNumber", []), 16)
    except Exception:  # noqa: BLE001
        return None


def heights():
    return [height(i) for i in range(4)]


def ctl(obj):
    s = socket.socket(socket.AF_UNIX)
    s.connect(os.path.join(R, "netfault", "ctl.sock"))
    s.sendall((json.dumps(obj) + "\n").encode())
    buf = b""
    while not buf.endswith(b"\n"):
        chunk = s.recv(65536)
        if not chunk:
            break
        buf += chunk
    s.close()
    return json.loads(buf or b"{}")


def lines(i, start=0):
    with open(os.path.join(R, f"m{i}", "v.log"), "rb") as f:
        f.seek(start)
        data = f.read()
    return [ANSI.sub("", l) for l in data.decode("utf-8", "replace").splitlines()]


def size(i):
    return os.path.getsize(os.path.join(R, f"m{i}", "v.log"))


def others_min(hs):
    vals = [h for j, h in enumerate(hs) if j != VICTIM and h is not None]
    return min(vals) if vals else None


def journal(i):
    try:
        return subprocess.run(["python3", "-I", VOTELOG, os.path.join(R, f"m{i}", "consensus")],
                              capture_output=True, text=True, timeout=30).stdout.strip()
    except Exception as e:  # noqa: BLE001
        return f"votelog failed: {e}"


# Warm-up: every layer past height 6 and level.
t0 = time.time()
while True:
    hs = heights()
    if all(h is not None and h >= 6 for h in hs) and max(hs) - min(hs) <= 1:
        break
    if time.time() - t0 > 300:
        log(f"warm-up failed: {hs}")
        sys.exit(1)
    time.sleep(1)
log(f"warm: heights {hs}")

# Anchor on member 0's COMMIT lines.
pos = size(0)
anchor = None
while anchor is None:
    time.sleep(0.05)
    for l in lines(0, pos):
        m = re.match(r"^COMMIT view=(\d+)", l)
        if m:
            v = int(m.group(1))
            if (v + 1) % 4 != VICTIM and (v + 2) % 4 != VICTIM:
                anchor = v
    pos = size(0)
vpos = size(VICTIM)
before = heights()
t_cut = time.time()
log(f"anchor COMMIT view={anchor}; heights {before}; cut *->{VICTIM}: {ctl({'link': f'*->{VICTIM}', 'action': 'blackhole', 'mode': 'drop'})}")
time.sleep(WINDOW)
mid = heights()
t_heal = time.time()
log(f"heal after {t_heal - t_cut:.2f} s: {ctl({'link': f'*->{VICTIM}', 'action': 'heal'})}; heights {mid}")

recovered = None
gap_seen = None
last = None
while time.time() - t_heal < WAIT:
    hs = heights()
    om = others_min(hs)
    if hs != last:
        log(f"  +{time.time() - t_heal:6.2f}s heights {hs}")
        last = hs
    if hs[VICTIM] is not None and om is not None:
        if hs[VICTIM] < om and gap_seen is None:
            gap_seen = (time.time() - t_heal, hs)
        if hs[VICTIM] >= om and om > max(h for h in before if h is not None):
            recovered = time.time() - t_heal
            break
    time.sleep(0.25)

# Which views did the victim miss, and what brought it back.
vl = lines(VICTIM, vpos)
recv = [l for l in vl if re.search(r"sending vote to leader view=", l)]
path = [l for l in vl if re.search(r"range|by hash|block_by_hash|fetch|catch-up|missing|parent|behind|PayloadMissing|status", l, re.I)]
log(f"victim lines since the cut: {len(vl)}; votes sent: {len(recv)}")
for l in path[:25]:
    log(f"  path: {l[:260]}")
if recovered is not None:
    log(f"RESULT unaided: RECOVERED {recovered:.2f} s after heal ({recovered + WINDOW:.2f} s after the cut); first gap seen {gap_seen}")
else:
    log(f"RESULT unaided: NOT RECOVERED within {WAIT:.0f} s after heal; heights {heights()}")

# Plain restart of the same instance.
time.sleep(5)
subprocess.run(["bash", DEVNET, "stop", str(VICTIM)], check=False)
j = journal(VICTIM)
log(f"victim stopped; journal: {j}")
jviews = [int(x) for x in re.findall(r"(?:vote|commit/timeout) (\d+)", j)]
jlast = max(jviews) if jviews else None
time.sleep(2)
vpos = size(VICTIM)
t_start = time.time()
subprocess.run(["bash", DEVNET, "start", str(VICTIM)], check=False)
head_at = None
first_vote = first_cv = None
while time.time() - t_start < 300:
    hs = heights()
    om = others_min(hs)
    if head_at is None and hs[VICTIM] is not None and om is not None and hs[VICTIM] >= om:
        head_at = time.time() - t_start
        log(f"  restart: victim at head after {head_at:.2f} s: {hs}")
    for l in lines(VICTIM, vpos):
        if first_vote is None:
            m = re.search(r"sending vote to leader view=(\d+)", l)
            if m:
                first_vote = (int(m.group(1)), time.time() - t_start, l[:200])
        if first_cv is None:
            m = re.search(r"commit vote released after durable lock view=(\d+)|sending commit vote.*view=(\d+)", l)
            if m:
                first_cv = (int(m.group(1) or m.group(2)), time.time() - t_start, l[:200])
    if head_at is not None and first_vote is not None:
        break
    time.sleep(0.25)
floor_lines = [l for l in lines(VICTIM, vpos) if re.search(r"vote floor|journal", l)][:5]
for l in floor_lines:
    log(f"  restart: {l[:220]}")
log(f"RESULT restart: head after {head_at} s; journal last view {jlast}; first vote {first_vote}; first commit vote {first_cv}")
if first_vote and jlast is not None:
    log(f"RESULT restart: first vote view {first_vote[0]} {'>' if first_vote[0] > jlast else '<='} journal last view {jlast}")
