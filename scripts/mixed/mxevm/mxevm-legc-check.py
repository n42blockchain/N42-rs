#!/usr/bin/env python3
"""mxevm leg C: the committee-pool ramp check (run with `python3 -I`).

usage: mxevm-legc-check.py <genesis.json> --rpc <url> ... [--min-blocks 60] [--restart <member>:<epoch> ...]
                           [--client 0:gov5,1:rs,2:rs,3:n42-26,4:n42-26]

On the leg-C chain (committeePool.rampBlocks = R, poolSize P, committeeSize C):
  * the lowest head on every RPC is >= --min-blocks;
  * hash, parentBeaconBlockRoot (and stateRoot, receiptsRoot) are equal at every height 0..H on every RPC;
    block 1's parentBeaconBlockRoot is zero (parent = genesis), every later one is non-zero;
  * miner == leader(header.view) (extraData N42H | view LE u64) on 1..H;
  * every client leads >= 3 blocks at heights >= R + 1 (after the ramp is complete);
  * each restarted member (--restart i:<epoch of its restart>) leads >= 1 block with timestamp after its restart,
    and its RPC reaches the fleet head;
  * the active slot count is not exposed by any RPC: the expected values are printed from the ramp formula
    (parent 9: C + (P - C) * 9 / R = 180,051 for R = 10; parent >= R: P) for the log checks.
Prints "mxevm-legc-check: PASS|FAIL ..." and the reasons; exit 0 on PASS.
"""
import argparse, json, sys, urllib.request


def rpc(url, m, p):
    r = urllib.request.Request(url, json.dumps({"jsonrpc": "2.0", "id": 1, "method": m, "params": p}).encode(),
                               {"content-type": "application/json"})
    out = json.load(urllib.request.urlopen(r, timeout=20))
    if out.get("error"):
        raise RuntimeError(out["error"])
    return out["result"]


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("genesis"); ap.add_argument("--rpc", action="append", required=True)
    ap.add_argument("--min-blocks", type=int, default=60)
    ap.add_argument("--restart", action="append", default=[])
    ap.add_argument("--client", default="0:gov5,1:rs,2:rs,3:n42-26,4:n42-26")
    ap.add_argument("--member-rpc", default="", help="i:url,... (a restarted member's own RPC)")
    a = ap.parse_args()
    g = json.load(open(a.genesis)); hs = g["config"]["hotstuff"]; cp = hs["committeePool"]
    R, P, C = int(cp["rampBlocks"]), int(cp["poolSize"]), int(cp["committeeSize"])
    vals = [v["address"].lower() for v in hs["validators"]]; ten = max(int(hs.get("leaderTenure", 1)), 1)
    client = {int(k): v for k, v in (x.split(":") for x in a.client.split(","))}
    fails, info = [], []
    heads = [int(rpc(u, "eth_blockNumber", []), 16) for u in a.rpc]
    H = min(heads)
    if H < a.min_blocks:
        fails.append(f"lowest head {H} < {a.min_blocks} (heads {heads})")
    led, ts_of, miner_of = {}, {}, {}
    for n in range(0, H + 1):
        bs = [rpc(u, "eth_getBlockByNumber", [hex(n), False]) for u in a.rpc]
        keys = [(b["hash"].lower(), (b.get("parentBeaconBlockRoot") or "").lower(), b["stateRoot"].lower(),
                 b["receiptsRoot"].lower()) for b in bs]
        if len(set(keys)) != 1:
            fails.append(f"block {n}: hash/parentBeaconRoot/stateRoot/receiptsRoot differ: "
                         + "; ".join(f"{u} {k[0][:12]} pbr {k[1][:12]}" for u, k in zip(a.rpc, keys)))
            continue
        b = bs[0]; pbr = keys[0][1]
        if n == 1 and int(pbr or "0x0", 16) != 0:
            fails.append(f"block 1 parentBeaconRoot {pbr} is not zero (parent is genesis)")
        if n >= 2 and int(pbr or "0x0", 16) == 0:
            fails.append(f"block {n} parentBeaconRoot is zero")
        if n == 0:
            continue
        ex = bytes.fromhex(b["extraData"][2:])
        if ex[:4] != b"N42H":
            fails.append(f"block {n}: no N42H extra"); continue
        view = int.from_bytes(ex[4:12], "little"); want = vals[(view // ten) % len(vals)]
        if b["miner"].lower() != want:
            fails.append(f"block {n}: miner {b['miner']} != leader(view {view}) {want}")
        idx = vals.index(b["miner"].lower()) if b["miner"].lower() in vals else -1
        miner_of[n] = idx; ts_of[n] = int(b["timestamp"], 16)
        if n >= R + 1:
            led.setdefault(client.get(idx, "?"), []).append(n)
    for c in sorted(set(client.values())):
        k = len(led.get(c, []))
        (info if k >= 3 else fails).append(f"{c} led {k} block(s) at height >= {R + 1}")
    mr = dict(x.split(":", 1) for x in a.member_rpc.split(",") if x)
    for r in a.restart:
        i, t = r.split(":"); i, t = int(i), int(t)
        after = [n for n, m in miner_of.items() if m == i and ts_of[n] >= t]
        (info if after else fails).append(f"member {i} ({client.get(i)}) restarted at {t}: led {len(after)} block(s) after it"
                                         + (f" (first {after[0]})" if after else ""))
        if str(i) in mr:
            try:
                hi = int(rpc(mr[str(i)], "eth_blockNumber", []), 16)
                (info if hi >= H else fails).append(f"member {i} RPC head {hi} (fleet lowest {H})")
            except Exception as e:
                fails.append(f"member {i} RPC not answering: {e}")
    act = lambda n: P if R == 0 or n >= R else min(C + (P - C) * n // R, P)
    info.append(f"active slots by parent (formula, not exposed by RPC): " + ", ".join(f"{n}:{act(n)}" for n in (0, 1, 5, 9, 10, 11)))
    print(f"mxevm-legc-check: {'PASS' if not fails else 'FAIL'} heads {heads}, blocks 0..{H} on {len(a.rpc)} RPCs, ramp {R} "
          f"(pool {P}, committee {C}); {len(fails)} failure(s)")
    for x in fails[:30]:
        print("  FAIL " + x)
    for x in info:
        print("  " + x)
    sys.exit(0 if not fails else 1)


if __name__ == "__main__":
    main()
