#!/usr/bin/env python3
"""mxevm: compare leg A's contract results on every RPC (run with `python3 -I`).

usage: mx-evm-check.py <manifest.json> [<manifest.json> ...] --rpc <url> [--rpc <url> ...] [--headers-to H] [--save snap.json]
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
Several manifests (leg A's sets, one EOA each) are merged. A manifest with a "ladder" (mx-evm-load.py --ladder, the
deployment size ladder) is checked rung by rung on EVERY RPC against its design: receipt status, gasUsed (the EIP-8037
rules' figure) and the code (eth_getCode equal to the runtime, so its keccak too, or empty); a rung designed to be
refused must have been refused. One line per rung follows the verdict line. Also from such a manifest: the header gasUsed of
every block holding a tx with designed gas figures, max(sum exec, sum state) (exact when the block holds only such txs,
a lower bound otherwise; with --genesis on a deferred-execution chain read `depth` headers later), on every RPC; each
packing group (LP) at most floor(block gas limit / 200M) per block and all included; the never-includable transfer (LT)
without a receipt and with its EOA's nonce 0 on every RPC (differing admission answers are printed as a FINDING).
A --senders manifest (L7 / LS / LH) is covered by the same receipt, code (the 7702 delegations), balance and nonce
comparisons; its held tx (LH-large's second transfer) must have no receipt on any RPC and its sender the recorded nonce. With --genesis, the miner of every tx's block is mapped
to its member and client (--client, default 0:gov5,1:rs,2:rs,3:n42-26,4:n42-26) and printed; the check requires that
every client proposed at least one block holding a creation tx of G1 or G2 (--coverage-only: just that, exit 0 when
covered, 4 when a client is missing).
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
    ap.add_argument("manifest", nargs="+")
    ap.add_argument("--genesis"); ap.add_argument("--client", default="0:gov5,1:rs,2:rs,3:n42-26,4:n42-26")
    ap.add_argument("--coverage-only", action="store_true")
    ap.add_argument("--rpc", action="append", required=True)
    ap.add_argument("--headers-to", type=int, default=None)
    ap.add_argument("--no-headers", action="store_true")
    ap.add_argument("--save"); ap.add_argument("--against")
    ap.add_argument("--at", default="latest")
    a = ap.parse_args()
    Ms = [json.load(open(m)) for m in a.manifest]
    M = {"faucet": Ms[0]["faucet"], "addresses": {}, "contracts": {}, "slots": {}, "expect_storage": {}, "expect_code": {}, "txs": []}
    for k, m in enumerate(Ms):
        tag = m.get("tag", str(k))
        for f in ("addresses", "contracts"):
            M[f].update({f"{tag}:{n}": ad for n, ad in m[f].items()})
        for ad, ss in m["slots"].items():
            M["slots"].setdefault(ad, []); M["slots"][ad] += [x for x in ss if x not in M["slots"][ad]]
        for ad, ss in m["expect_storage"].items():
            M["expect_storage"].setdefault(ad, {}).update(ss)
        M["expect_code"].update(m.get("expect_code", {}))
        M["txs"] += [dict(t, name=f"{tag}: {t['name']}") for t in m["txs"]]
    M["first_block"] = min(m["first_block"] for m in Ms); M["last_block"] = max(m["last_block"] for m in Ms)
    urls = a.rpc; ref = urls[0]
    at = a.at if a.at == "latest" else hex(int(a.at))
    diffs, design, counts = [], [], {}
    cover_line, cover_ok = "", True
    if a.genesis:
        vals = [v["address"].lower() for v in json.load(open(a.genesis))["config"]["hotstuff"]["validators"]]
        client = {int(k): v for k, v in (x.split(":") for x in a.client.split(","))}
        miner, covered = {}, {}
        for t in M["txs"]:
            r_ = rpc(ref, "eth_getTransactionReceipt", [t["hash"]])
            if not r_:
                continue
            bn = int(r_["blockNumber"], 16)
            if bn not in miner:
                mn = rpc(ref, "eth_getBlockByNumber", [hex(bn), False])["miner"].lower()
                miner[bn] = vals.index(mn) if mn in vals else -1
            t["_miner"] = miner[bn]
            if t["group"] in ("G1", "G2"):
                covered.setdefault(client.get(miner[bn], "?"), set()).add(bn)
        for t in M["txs"]:
            print(f"  tx {t['hash'][:12]} block {t.get('block', '?')} miner member {t.get('_miner')} "
                  f"({client.get(t.get('_miner'), '?')}) status {t.get('status')} designed {t['expect_status']}  {t['name']}")
        # creation coverage applies to manifests that hold the ladder's G1/G2 groups (a --senders one has none)
        missing = sorted(set(client.values()) - set(covered)) if any(t["group"] in ("G1", "G2") for t in M["txs"]) else []
        cover_ok = not missing
        cover_line = ("creation blocks (G1/G2) by proposer: " + ", ".join(f"{c} {sorted(b)}" for c, b in sorted(covered.items()))
                      + (f"; MISSING {missing}" if missing else "; every client covered"))
        print("mx-evm-check: " + cover_line)
        if a.coverage_only:
            sys.exit(0 if cover_ok else 4)
        if missing:
            design.append(cover_line)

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

    # deployment size ladder: the design on every RPC (receipts and code are also compared across RPCs above)
    ladder_lines = []
    for m in Ms:
        for e in m.get("ladder", []):
            lab = f"ladder {m.get('tag')}: {e['label']} ({e['size']} B, gas {e['gas']})"
            if e.get("refused") is not None or not e.get("hash"):
                ok = bool(e.get("expect_refused"))
                if not ok:
                    design.append(f"{lab} refused at the RPC ({e.get('refused')}), designed status {e['expect_status']}")
                ladder_lines.append(f"{lab}: refused ({str(e.get('refused'))[:80]}) designed "
                                    f"{'refusal' if e.get('expect_refused') else 'status %d' % e['expect_status']} {'ok' if ok else 'BAD'}")
                continue
            rs_ = each("eth_getTransactionReceipt", [e["hash"]], norm_receipt)
            want = (e["runtime"].lower() if "runtime" in e else "0x" + "00" * e["size"]) if e["expect_status"] == 1 else "0x"
            codes = each("eth_getCode", [e["address"], at], b)
            st = [r_["status"] if isinstance(r_, dict) else r_ for r_ in rs_]
            gu = [r_["gasUsed"] if isinstance(r_, dict) else r_ for r_ in rs_]
            cp = ["present" if c == want and c != "0x" else "empty" if c == "0x" else "WRONG" for c in codes]
            bad_u = [u for u, s_, g_, c in zip(urls, st, gu, codes)
                     if s_ != e["expect_status"] or g_ != e["expect_gasUsed"] or c != want]
            for u in bad_u:
                design.append(f"{lab} on {u}: status/gasUsed/code differ from the design "
                              f"(status {e['expect_status']}, gasUsed {e['expect_gasUsed']}, code {'runtime' if want != '0x' else 'empty'})")
            same = lambda xs: str(xs[0]) if len(set(map(str, xs))) == 1 else "/".join(map(str, xs))
            ladder_lines.append(f"{lab}: status {same(st)} gasUsed {same(gu)} code {same(cp)} on {len(urls)} RPCs; designed "
                                f"{e['expect_status']} / {e['expect_gasUsed']} / {'present' if want != '0x' else 'empty'} "
                                f"{'ok' if not bad_u else 'BAD'}")

    # header gasUsed of every block holding a tx with designed gas figures (ladder, packing): max(sum exec, sum
    # state) (EIP-8037), exact when the block holds only such txs, a lower bound otherwise (other txs only add). Under
    # deferred execution (Profile 1 always) the figure is in the header `depth` blocks later.
    gas_lines = []
    exp = {t["hash"]: t for t in M["txs"] if "expect_exec" in t}
    if exp:
        depth = 0
        if a.genesis:
            cfg = json.load(open(a.genesis))["config"]
            if cfg.get("n42Profile") == 1:
                depth = int(cfg.get("hotstuff", {}).get("deferredExecutionDepth", 1))
            elif "deferredExecutionTime" in cfg:
                depth = int(cfg.get("deferredExecutionDepth", 1))
        blocks = {}
        for h in exp:
            r_ = rpc(ref, "eth_getTransactionReceipt", [h])
            if r_:
                blocks.setdefault(int(r_["blockNumber"], 16), []).append(h)
        for bn, ours in sorted(blocks.items()):
            txs = rpc(ref, "eth_getBlockByNumber", [hex(bn), False])["transactions"]
            sx = sum(exp[h]["expect_exec"] for h in ours); ss = sum(exp[h]["expect_state"] for h in ours)
            want, exact = max(sx, ss), len(txs) == len(ours)
            got = each("eth_getBlockByNumber", [hex(bn + depth), False], lambda h_: q(h_["gasUsed"]) if h_ else None)
            bad_u = [u for u, g_ in zip(urls, got) if not isinstance(g_, int) or (g_ != want if exact else g_ < want)]
            for u in bad_u:
                design.append(f"header {bn + depth} gasUsed on {u}: {got[urls.index(u)]}, designed "
                              f"{'' if exact else '>= '}{want} (block {bn}: {len(ours)} designed txs of {len(txs)})")
            same = lambda xs: str(xs[0]) if len(set(map(str, xs))) == 1 else "/".join(map(str, xs))
            gas_lines.append(f"block {bn} ({len(ours)} designed of {len(txs)} txs): header {bn + depth} gasUsed {same(got)} "
                             f"on {len(urls)} RPCs; designed {'' if exact else '>= '}{want} = max(exec {sx}, state {ss}) "
                             f"{'ok' if not bad_u else 'BAD'}")

    # packing groups (LP) on the reference RPC (receipts are compared across RPCs above): at most floor(gas limit /
    # tx gas) per block, all included, spread over enough blocks
    for m in Ms:
        bgl = m.get("block_gas_limit")
        for g in m.get("pack", []):
            per = {}
            for e in g["txs"]:
                r_ = rpc(ref, "eth_getTransactionReceipt", [e["hash"]]) if e.get("hash") and e.get("refused") is None else None
                per.setdefault(q(r_["blockNumber"]) if r_ else None, []).append(e["hash"])
            cap = bgl // e["gas"] if bgl and "gas" in e else bgl // 200_000_000 if bgl else 2
            ok = None not in per and max(map(len, per.values())) <= cap and len(per) >= -(-len(g["txs"]) // cap)
            line = (f"pack {m.get('tag')} {g['rep']}: per block {dict(sorted((k, len(v)) for k, v in per.items() if k is not None))}"
                    f"{' (some not included)' if None in per else ''}, at most {cap}; leaders "
                    f"{sorted(set(c for _, c in g.get('leaders', {}).values()))} {'ok' if ok else 'BAD'}")
            gas_lines.append(line)
            if not ok:
                design.append(line)
        if m.get("pack_coverage") is not None:
            gas_lines.append(f"pack coverage {m.get('tag')}: {m['pack_coverage']}")

    # the never-includable transfer (LT): on every RPC no receipt and its EOA's nonce still 0
    for m in Ms:
        for e in m.get("never", []):
            rs_ = each("eth_getTransactionReceipt", [e["hash"]], lambda r_: r_ is not None)
            ns_ = each("eth_getTransactionCount", [e["eoa"], at], q)
            bad_u = [u for u, r_, n_ in zip(urls, rs_, ns_) if r_ is not False or n_ != 0]
            for u in bad_u:
                design.append(f"never-includable {e['hash']} (via {e['rpc']}) on {u}: receipt {rs_[urls.index(u)]}, "
                              f"nonce {ns_[urls.index(u)]}")
            gas_lines.append(f"never-includable gas {e.get('gas')} via {e['rpc']}: "
                             f"{'admitted' if e.get('admitted') else 'refused: ' + str(e.get('refused'))[:90]}; "
                             f"{'never included on every RPC' if not bad_u else 'INCLUDED or nonce moved'}")
        ans = {("admitted" if e.get("admitted") else str(e.get("refused"))[:60]) for e in m.get("never", [])}
        if len(ans) > 1:
            gas_lines.append("FINDING (not a failure): the RPCs' admission answers to the never-includable transfer differ")

    # held txs (--senders LH-large's second transfer): never includable while its sender's balance is under the worst
    # case; on every RPC no receipt and the sender's nonce as recorded
    for m in Ms:
        for e in m.get("held", []):
            rs_ = each("eth_getTransactionReceipt", [e["hash"]], lambda r_: r_ is not None)
            ns_ = each("eth_getTransactionCount", [e["eoa"], at], q)
            bad_u = [u for u, r_, n_ in zip(urls, rs_, ns_) if r_ is not False or n_ != e["nonce"]]
            for u in bad_u:
                design.append(f"held {e['hash']} on {u}: receipt {rs_[urls.index(u)]}, nonce {ns_[urls.index(u)]} "
                              f"(designed none, {e['nonce']})")
            gas_lines.append(f"held {e['hash'][:12]} ({e['why']}): {'not included, nonce ' + str(e['nonce']) + ' on every RPC' if not bad_u else 'BAD'}")
        sd = m.get("senders")
        if sd:
            gas_lines.append(f"senders {m.get('tag')}: L7 window {[(w['block'], w['client']) for w in sd.get('l7_window', [])]}, "
                             f"included {[e['j'] for e in sd.get('l7', []) if e.get('included')]}; LA "
                             f"{[(e['block_b'], e['block_a'], e['authorization']) for e in sd.get('la', [])]}; LS blocks "
                             f"{[(e['block_a'], e['block_b'], e['first_answer_b'][:30]) for e in sd.get('ls', [])]}; LH "
                             f"{[(e['kind'], e.get('block_1'), e.get('block_2', 'held')) for e in sd.get('lh', [])]}")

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
    for d in ladder_lines + gas_lines:
        print("  " + d)
    for d in diffs[:40] + design[:40]:
        print("  " + d)
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
