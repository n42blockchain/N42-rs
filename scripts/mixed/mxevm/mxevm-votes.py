#!/usr/bin/env python3
"""mxevm: votes on the blocks led while EIP-7702 senders' transfers were pending (run with `python3 -I`).

usage: mxevm-votes.py <evm-manifest-senders.json> <ab dir> --rs 1,2

A client whose pre-vote check refused senders with code would withhold its Round-1 vote; at n = 5, quorum 4, that is a
missing vote (or a stall with two), not a refused tx. No client exposes per-block vote counts over RPC, so this reads
the rs members' logs (<ab dir>/m<i>/v.log*):
  * every rs member that is not the leader must have sent its Round-1 vote for the block ("sending vote to leader
    view=V block_hash=H") and its commit vote ("sending commit vote ... block_hash=H");
  * when an rs member led the block, its "block committed! ... votes=R1+R2" line gives the votes it collected (the
    leader proceeds at quorum, so a fifth vote may arrive later and is not in that figure).
gov5 and n42-26 report their own members' votes for the listed blocks (handoff). Prints one line per block and a
verdict line "mxevm-votes: PASS|FAIL ..."; exit 0 on PASS.
"""
import argparse, glob, json, re, sys

ANSI = re.compile(r"\x1b\[[0-9;]*m")


def lines(path):
    out = []
    for f in sorted(glob.glob(path + "*")):
        with open(f, "rb") as fh:
            out += [ANSI.sub("", l.decode("utf-8", "replace")) for l in fh]
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("manifest"); ap.add_argument("ab")
    ap.add_argument("--rs", default="1,2", help="the members running rs")
    a = ap.parse_args()
    M = json.load(open(a.manifest))
    rs = [int(x) for x in a.rs.split(",") if x != ""]
    logs = {i: lines(f"{a.ab}/m{i}/v.log") for i in rs}
    blocks = {}
    sd = M.get("senders", {})
    for e in sd.get("l7_window", []) + sd.get("l7", []):
        if e.get("block_hash"):
            blocks[e["block"]] = (e["block_hash"].lower(), e.get("leader"), e.get("client"))
    bad, out = [], []
    for bn, (h, ldr, cl) in sorted(blocks.items()):
        parts = []
        for i in rs:
            ls = [l for l in logs[i] if h in l.lower()]
            if i == ldr:
                v = [re.search(r"votes=(\S+)", l) for l in ls if "block committed!" in l]
                v = [x.group(1) for x in v if x]
                parts.append(f"rs {i} led: votes {v[0] if v else '?'}")
                if not v:
                    bad.append(f"block {bn}: rs leader {i} logged no commit for {h[:12]}")
                continue
            r1 = any("sending vote to leader" in l for l in ls)
            r2 = any("sending commit vote" in l for l in ls)
            parts.append(f"rs {i} R1 {'sent' if r1 else 'MISSING'} R2 {'sent' if r2 else 'MISSING'}")
            if not (r1 and r2):
                bad.append(f"block {bn}: rs member {i} R1 {r1} R2 {r2}")
        out.append(f"  block {bn} {h[:14]} leader member {ldr} ({cl}): " + "; ".join(parts))
    print(f"mxevm-votes: {'PASS' if not bad and blocks else 'FAIL'} {len(blocks)} blocks led while 7702 senders' "
          f"transfers were pending, rs members {rs}{'' if blocks else ' (no blocks in the manifest)'}")
    for l in out + ["  BAD " + b for b in bad]:
        print(l)
    sys.exit(0 if not bad and blocks else 1)


if __name__ == "__main__":
    main()
