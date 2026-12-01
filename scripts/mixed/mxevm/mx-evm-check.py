#!/usr/bin/env python3
"""mxevm: compare leg A's contract results on every RPC (run with `python3 -I`).

usage: mx-evm-check.py <manifest.json> --rpc <url> [--rpc <url> ...] [--headers-to H] [--save snap.json]
                       [--against snap.json] [--at latest|<n>]

Compared on every RPC against the first one (and against the loader's design where it set one):
  * eth_getStorageAt for every touched slot (zeroed ones too); quantities normalised (gov5 returns unpadded hex);
  * eth_getCode, eth_getTransactionCount, eth_getBalance for every manifest address (destroyed ones too);
  * eth_getTransactionReceipt for every tx: status, gasUsed, cumulativeGasUsed, contractAddress, blockHash,
    blockNumber, transactionIndex, type, effectiveGasPrice, and each log's address, topics, data and logIndex;
  * eth_getLogs over the manifest's block range (every log, the background load's EIP-7708 logs included);
  * headers 0..H (default: the lowest head): hash, stateRoot, receiptsRoot, logsBloom, gasUsed, parentBeaconRoot.
--save writes the receipts and logs it fetched; --against compares them with an earlier --save (the re-org-free
check: the two fetches must be identical). Balances, nonces, code and storage are read at --at (default latest:
nothing the loader touched changes after it, the faucet excepted, which is skipped for balance/nonce).
Prints one line "mx-evm-check: PASS ..." or "mx-evm-check: FAIL ..." and then the diffs; exit 0 on PASS.
"""
import argparse, json, sys, urllib.request


def rpc(url, m, p, timeout=20):
    r = urllib.request.Request(url, json.dumps({"jsonrpc": "2.0", "id": 1, "method": m, "params": p}).encode(),
                               {"content-type": "application/json"})
    out = json.load(urllib.request.urlopen(r, timeout=timeout))
    if out.get("error"):
        raise RuntimeError(f"{m}: {out['error']}")
    return out.get("result")


def q(x):              # quantity -> int (None stays None)
    return None if x is None else int(x, 16) if isinstance(x, str) else int(x)


def b(x):              # bytes -> lowercase 0x hex (None stays None)
    return None if x is None else x.lower()


def norm_log(l):
    return {"address": b(l.get("address")), "topics": [b(t) for t in l.get("topics", [])], "data": b(l.get("data")),
            "logIndex": q(l.get("logIndex")), "blockNumber": q(l.get("blockNumber")), "blockHash": b(l.get("blockHash")),
            "transactionHash": b(l.get("transactionHash")), "transactionIndex": q(l.get("transactionIndex")),
            "removed": bool(l.get("removed", False))}


def norm_receipt(r):
    if r is None:
        return None
    return {"status": q(r.get("status")), "gasUsed": q(r.get("gasUsed")), "cumulativeGasUsed": q(r.get("cumulativeGasUsed")),
            "contractAddress": b(r.get("contractAddress")), "blockHash": b(r.get("blockHash")),
            "blockNumber": q(r.get("blockNumber")), "transactionIndex": q(r.get("transactionIndex")),
            "type": q(r.get("type")), "effectiveGasPrice": q(r.get("effectiveGasPrice")),
            "from": b(r.get("from")), "to": b(r.get("to")), "logsBloom": b(r.get("logsBloom")),
            "logs": [norm_log(l) for l in r.get("logs", [])]}


HDR = ("hash", "stateRoot", "receiptsRoot", "logsBloom", "gasUsed", "parentBeaconBlockRoot", "parentHash", "miner")


def norm_header(h):
    if h is None:
        return None
    return {k: (q(h.get(k)) if k == "gasUsed" else b(h.get(k))) for k in HDR}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("manifest")
    ap.add_argument("--rpc", action="append", required=True)
    ap.add_argument("--headers-to", type=int, default=None)
    ap.add_argument("--no-headers", action="store_true")
    ap.add_argument("--save"); ap.add_argument("--against")
    ap.add_argument("--at", default="latest")
    a = ap.parse_args()
    M = json.load(open(a.manifest))
    urls = a.rpc; ref = urls[0]
    at = a.at if a.at == "latest" else hex(int(a.at))
    diffs, design, counts = [], [], {}

    def cmp(what, vals):
        counts[what.split(" ")[0]] = counts.get(what.split(" ")[0], 0) + 1
        base = vals[0]
        for u, v in zip(urls[1:], vals[1:]):
            if v != base:
                diffs.append(f"{what}: {ref} {json.dumps(base)[:300]} != {u} {json.dumps(v)[:300]}")

    def each(m, p, f=lambda x: x):
        out = []
        for u in urls:
            try:
                out.append(f(rpc(u, m, p)))
            except Exception as e:
                out.append(f"ERROR {str(e)[:120]}")
        return out

    # state
    addrs = dict(M["addresses"]); addrs.update(M["contracts"])
    for name, ad in sorted(addrs.items()):
        cmp(f"code {name} {ad}", each("eth_getCode", [ad, at], b))
        if ad.lower() == M["faucet"].lower():
            continue
        cmp(f"balance {name} {ad}", each("eth_getBalance", [ad, at], q))
        cmp(f"nonce {name} {ad}", each("eth_getTransactionCount", [ad, at], q))
    for ad, ss in M["slots"].items():
        for s in ss:
            v = each("eth_getStorageAt", [ad, s, at], q)
            cmp(f"storage {ad} {s}", v)
            e = M["expect_storage"].get(ad, {}).get(s)
            if e is not None and v[0] != int(e, 16):
                design.append(f"storage {ad} {s} = {v[0]} on {ref}, designed {int(e, 16)}")
    for ad, c in M.get("expect_code", {}).items():
        v = each("eth_getCode", [ad, at], b)
        if v[0] != c.lower():
            design.append(f"code {ad} on {ref} is {'empty' if v[0] == '0x' else 'present'}, designed {'empty' if c == '0x' else 'present'}")

    # receipts
    snap = {"receipts": {}, "logs": None}
    for t in M["txs"]:
        v = each("eth_getTransactionReceipt", [t["hash"]], norm_receipt)
        cmp(f"receipt {t['group']} '{t['name']}' {t['hash']}", v)
        snap["receipts"][t["hash"]] = v[0]
        if isinstance(v[0], dict) and v[0]["status"] != t["expect_status"]:
            design.append(f"receipt {t['hash']} ({t['name']}) status {v[0]['status']}, designed {t['expect_status']}")
        if v[0] is None:
            design.append(f"receipt {t['hash']} ({t['name']}) missing on {ref}")

    # logs over the round's range
    lo, hi = M["first_block"], M["last_block"]
    v = each("eth_getLogs", [{"fromBlock": hex(lo), "toBlock": hex(hi)}],
             lambda ls: sorted((norm_log(l) for l in ls), key=lambda l: (l["blockNumber"], l["logIndex"])))
    cmp(f"logs {lo}..{hi}", v); snap["logs"] = v[0]
    nlogs = len(v[0]) if isinstance(v[0], list) else v[0]

    # headers 0..H
    if not a.no_headers:
        H = a.headers_to
        if H is None:
            hs = [q(x) for x in each("eth_blockNumber", []) if not str(x).startswith("ERROR")]
            H = min(hs) if len(hs) == len(urls) else -1
            if H < 0:
                diffs.append("an RPC did not answer eth_blockNumber")
        for n in range(0, H + 1):
            cmp(f"header {n}", each("eth_getBlockByNumber", [hex(n), False], norm_header))
    else:
        H = None

    # re-org-free: the second fetch equals the first
    if a.against:
        old = json.load(open(a.against))
        for h, r in old["receipts"].items():
            if snap["receipts"].get(h) != r:
                diffs.append(f"re-org check: receipt {h} changed: {json.dumps(r)[:200]} -> {json.dumps(snap['receipts'].get(h))[:200]}")
        if old["logs"] != snap["logs"]:
            diffs.append(f"re-org check: logs {lo}..{hi} changed ({len(old['logs'])} -> {len(snap['logs']) if isinstance(snap['logs'], list) else snap['logs']})")
        counts["reorg-compared"] = len(old["receipts"]) + 1
    if a.save:
        snap["head_at_save"] = max(q(x) for x in each("eth_blockNumber", []) if not str(x).startswith("ERROR"))
        json.dump(snap, open(a.save, "w"), indent=0)

    ok = not diffs and not design
    print(f"mx-evm-check: {'PASS' if ok else 'FAIL'} on {len(urls)} RPCs: {len(M['txs'])} receipts, {nlogs} logs in "
          f"{lo}..{hi}, headers 0..{H}, {sum(len(s) for s in M['slots'].values())} slots, {len(addrs)} addresses; "
          f"{len(diffs)} cross-RPC diffs, {len(design)} design diffs" + (f"; re-org check against {a.against}" if a.against else ""))
    for d in diffs[:40] + design[:40]:
        print("  " + d)
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
