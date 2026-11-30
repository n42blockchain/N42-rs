#!/usr/bin/env python3
# Copyright (c) 2017-2025 N42 Contributors
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Build a Profile-1 testnet genesis with the AM39 configDigest in extraData.

usage: p1-testnet-genesis.py --validators <vals.json> --t0 <epoch> --out <genesis.json>
                             [--chain-id 1144] [--seed-hex 0x<64 hex>] [--faucet 0x<40 hex>]
                             [--base <genesis.json>]

The base is gov5's V1 vector genesis (crates/n42/qmdb-reth/testdata/profile1/gov5/V1/genesis_8s.json):
the standard config and alloc (the four Prague system contracts and the faucet) with the parameters
every v1.3 mixed round ran on (baseTimeoutMs 24000, blockIntervalMs 8000, maxTimeoutMs 96000,
leaderTenure 1, epochLength 10800). Only these fields are replaced:
  config.chainId, config.hotstuff.validators, config.hotstuff.committeePool.seedHex,
  config.hotstuff.devFaucetAddress (and the faucet's alloc entry moves with it), timestamp, extraData.
The base's faucet (0x42e9...586e) is a test account: gov5's gate-3 load generator funds its senders
from it, so its key is not secret. The script refuses to keep it unless --keep-dev-faucet is given.

<vals.json> is a JSON array in leader order: [{"address": "0x<20 bytes>", "blsKey": "0x<48 bytes>"}, ...],
at least 4 entries, addresses and keys unique. h2_keygen's validators.json is accepted (its
"bls_public_key" is read as blsKey), but its placeholder addresses are refused: each address is the
validator's coinbase (block reward recipient) and must be an account its operator controls. Without --seed-hex a random seed is drawn and printed.

The configDigest comes from scripts/p1-config-digest.py (the reference encoding) and is checked
again with --check; the script also checks that the timestamp does not enter the digest. It prints
the digest and the file's sha256. Load the file in every client and compare the genesis hash
(docs/TESTNET_V13_UPGRADE.md section 2, step G4) before anyone starts on it.
"""
import argparse, hashlib, json, os, re, secrets, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
BASE = os.path.join(ROOT, "crates/n42/qmdb-reth/testdata/profile1/gov5/V1/genesis_8s.json")
DIGEST = os.path.join(HERE, "p1-config-digest.py")
DEV_FAUCET = "0x42e9819036f61bf665d5f727e8c03121f12f586e"
RETIRED = {94, 95, 1142, 1143, 4242}  # 4242: AM41 injection rounds only


def die(msg):
    sys.exit(f"REFUSED: {msg}")


def digest(path, check=False):
    r = subprocess.run([sys.executable, "-I", DIGEST, path] + (["--check"] if check else []),
                       capture_output=True, text=True)
    if r.returncode != 0:
        die(f"p1-config-digest.py{' --check' if check else ''} failed on {path}: {r.stdout}{r.stderr}")
    return r.stdout.split()[-1]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--validators", required=True)
    ap.add_argument("--t0", required=True, type=int)
    ap.add_argument("--out", required=True)
    ap.add_argument("--chain-id", type=int, default=1144)
    ap.add_argument("--seed-hex")
    ap.add_argument("--faucet")
    ap.add_argument("--base", default=BASE)
    ap.add_argument("--keep-dev-faucet", action="store_true",
                    help="keep the base's faucet address (its key is in gov5's test load tooling)")
    a = ap.parse_args()

    if a.chain_id in RETIRED:
        die(f"chain id {a.chain_id} is retired or reserved (standard section 5, AM41)")
    if os.path.exists(a.out):
        die(f"{a.out} exists; a cut genesis is never overwritten")
    vals = json.load(open(a.validators))
    if not isinstance(vals, list) or len(vals) < 4:
        die("the validator file must be a JSON array of at least 4 entries")
    for i, v in enumerate(vals):
        if "bls_public_key" in v and "blsKey" not in v:  # h2_keygen's validators.json
            v["blsKey"] = v.pop("bls_public_key")
        if set(v) != {"address", "blsKey"}:
            die(f"validator {i}: keys must be exactly address, blsKey (got {sorted(v)})")
        if not re.fullmatch(r"0x[0-9a-fA-F]{40}", v["address"]):
            die(f"validator {i}: address is not 20 bytes of hex")
        if int(v["address"], 16) < 2**32:
            die(f"validator {i}: address {v['address']} is a placeholder (h2_keygen writes 0x..01, 0x..02, ...); "
                "set each validator's reward address")
        if not re.fullmatch(r"0x[0-9a-fA-F]{96}", v["blsKey"]):
            die(f"validator {i}: blsKey is not 48 bytes of hex")
    if len({v["address"].lower() for v in vals}) != len(vals):
        die("duplicate validator address")
    if len({v["blsKey"].lower() for v in vals}) != len(vals):
        die("duplicate BLS key")
    seed = a.seed_hex or "0x" + secrets.token_hex(32)
    if not re.fullmatch(r"0x[0-9a-f]{64}", seed):
        die("--seed-hex must be 0x and 64 lowercase hex digits")

    g = json.load(open(a.base))
    h = g["config"]["hotstuff"]
    old_faucet = h["devFaucetAddress"]
    g["config"]["chainId"] = a.chain_id
    h["validators"] = vals
    h["committeePool"]["seedHex"] = seed
    if a.faucet:
        if not re.fullmatch(r"0x[0-9a-fA-F]{40}", a.faucet):
            die("--faucet is not 20 bytes of hex")
        entry = g["alloc"].pop(old_faucet)
        g["alloc"][a.faucet] = entry
        h["devFaucetAddress"] = a.faucet
    if h["devFaucetAddress"].lower() == DEV_FAUCET and not a.keep_dev_faucet:
        die(f"the faucet is still {DEV_FAUCET}: its key is in the test load tooling, so anyone with it can "
            "drain the faucet; pass --faucet <an address whose key the operator holds> (or --keep-dev-faucet)")
    g["timestamp"] = hex(a.t0)
    g["extraData"] = "0x"

    tmp = a.out + ".tmp"
    json.dump(g, open(tmp, "w"), indent=2)
    d0 = digest(tmp)
    g["timestamp"] = hex(a.t0 + 1)
    json.dump(g, open(tmp, "w"), indent=2)
    if digest(tmp) != d0:
        os.remove(tmp)
        die("the timestamp changes the configDigest")
    g["timestamp"] = hex(a.t0)
    g["extraData"] = d0
    json.dump(g, open(tmp, "w"), indent=2)
    digest(tmp, check=True)
    os.rename(tmp, a.out)
    sha = hashlib.sha256(open(a.out, "rb").read()).hexdigest()
    print(f"{a.out}: chainId {a.chain_id}, {len(vals)} validators, seedHex {seed}, "
          f"faucet {h['devFaucetAddress']}, T0 {a.t0}")
    print(f"configDigest {d0}")
    print(f"sha256 {sha}")


if __name__ == "__main__":
    main()
