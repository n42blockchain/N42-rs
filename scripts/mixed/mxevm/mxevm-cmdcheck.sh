#!/bin/bash
# mxevm-cmdcheck.sh <client> <pid> [<pid> ...]  -- the command-line (S) check, next to mxevm-envcheck.sh.
# rs, h2_validator: must contain --chain; must not contain --chain-id, --genesis, --validators, a literal --bls-key,
#   a literal --node-key (its value must be an existing file, never a key), --el-ingest, --direct-block-push.
# rs, n42 node: none of --debug.*, --dev*, --engine.allow-unwind-canonical-header, --engine.state-root-fallback;
#   no debug or admin in --http.api / --ws.api.
# gov5, n42-26: the --http.api / --ws.api rule (their own forbidden-flag tables are checked by them).
# Prints one line per process and "cmdcheck <client>: OK|VIOLATION"; exit 0 OK, 1 violation, 2 error.
C=${1:?client}; shift
python3 -I - "$C" "$@" <<'PY'
import os, re, sys
c, pids = sys.argv[1], sys.argv[2:]
bad = 0
def val(av, name):
    out = []
    for k, x in enumerate(av):
        if x == name and k + 1 < len(av): out.append(av[k + 1])
        elif x.startswith(name + "="): out.append(x.split("=", 1)[1])
    return out
def has(av, name): return any(x == name or x.startswith(name + "=") for x in av)
for p in pids:
    try: av = open(f"/proc/{p}/cmdline", "rb").read().split(b"\0")[:-1]
    except Exception as e: print(f"cmdcheck {c} pid {p}: cmdline not readable: {e}"); sys.exit(2)
    av = [x.decode(errors="replace") for x in av]; prog = os.path.basename(av[0]) if av else "?"
    v = []
    for api in ("--http.api", "--ws.api"):
        for s in val(av, api):
            if re.search(r"\b(debug|admin)\b", s): v.append(f"{api} {s}")
    if c == "rs" and prog == "h2_validator":
        if not has(av, "--chain"): v.append("no --chain")
        for f in ("--chain-id", "--genesis", "--validators", "--bls-key", "--el-ingest", "--direct-block-push"):
            if has(av, f): v.append(f)
        for nk in val(av, "--node-key"):
            if re.fullmatch(r"(0x)?[0-9a-fA-F]{64}", nk) or not os.path.isfile(nk): v.append(f"--node-key literal or not a file")
    elif c == "rs" and prog == "n42":
        for x in av:
            if x.startswith("--debug.") or x.startswith("--dev") or x.split("=")[0] in ("--engine.allow-unwind-canonical-header", "--engine.state-root-fallback"):
                v.append(x.split("=")[0])
    elif c == "rs":
        v.append(f"unexpected program {prog}")
    short = " ".join(av)[:90]
    if v: bad = 1; print(f"cmdcheck {c} pid {p} ({short}): NOT ALLOWED: {', '.join(v)}")
    else: print(f"cmdcheck {c} pid {p} ({prog}): ok")
print(f"cmdcheck {c}: {'VIOLATION' if bad else 'OK'} ({len(pids)} processes)")
sys.exit(bad)
PY
