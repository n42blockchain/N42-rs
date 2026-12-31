#!/usr/bin/env bash
# A profile-1 round with many validators sharing few execution layers (gate 5 of
# docs/MIXED_PRODUCTION_STANDARD_V1_RC.md: >= 100 validators, several per
# execution layer). P1M_N `h2_validator`s over P1M_E `n42 node` execution layers;
# validator i drives layer i mod P1M_E. See docs/PROFILE1_100_VALIDATORS.md.
#
#   scripts/profile1-many.sh genesis <out> | init | up | status | timing | down
#
#   genesis <out>   P1M_GENESIS_BASE (the V1 genesis_8s.json) with its validator set
#                   replaced by P1M_N validators; nothing else changes. Validators 0-3
#                   are V1's (same keys, same addresses); validator i's BLS secret is
#                   0x00 || sha256("n42-profile1-test-validator-<i>")[1:] (TEST ONLY,
#                   the derivation of scripts/profile1-round.sh) and, from 4 on, its
#                   address sha256("n42-profile1-test-validator-address-<i>")[0:20].
#   init            copies P1M_GENESIS with "timestamp" = now, inits every layer
#   up              starts the layers (N42_IMPORT_ONCE=1: one import per block per
#                   layer however many keys bring it), then the validators, every
#                   validator dialling every other (full mesh)
#   status          per layer height and head; per validator led / timeouts / refusals
#   timing          per view led: build -> PrepareQC -> commit on the leader (ms)
#   down            SIGTERM validators, then layers (only this run dir's processes)
#
#   P1M_N=100 P1M_E=4 P1M_DIR=/data/n42-build/p1-many P1M_BIN=<release dir>
#   P1M_GENESIS=<file> (default $P1M_DIR/genesis-<N>.json, written by `genesis`)
#   P1M_P2P_BASE=31000  validator i listens on base+i (body channel base+1000+i)
#   P1M_EL_BASE=22000   layer e: HTTP base+e, authrpc base+200+e, devp2p base+300+e
#   P1M_CPUS            taskset list (default skips the faulty core 99/227)
#   P1M_VAL_THREADS=2   tokio workers per validator (--worker-threads)
#   P1M_VOTE_FLOOR=<view> AM43: --consensus.vote-floor for every validator `up` starts
#                   without a vote-log.bin (one with a log relies on it);
#                   unset: 0 only on a validator's first start after `init` (marker
#                   v<i>/.fresh-floor0, no vote-log.bin), nothing on a restart
#   P1M_SKIP="0 1 ..."  validator indices another client runs (mixed gate 5): not
#                       started here, not dialled by index (their peer ids are foreign)
#   P1M_EXTRA_PEERS="<multiaddr> ..."  foreign members every validator here dials; a
#                   binary that requires the connection allowlist on profile 1 accepts the
#                   listed members only: name them all, with /p2p/<id> (one without an id:
#                   --p2p.open for all)
#   P1M_GENESIS_NOW=0   init uses P1M_GENESIS byte for byte (a shared mixed-round
#                       genesis); default 1 stamps "timestamp" = now
#
# NOT RUNNABLE ON A PROFILE-1 GENESIS since the start-up environment allowlist
# (2026-11-30, crates/n42/qmdb-reth/src/profile1.rs refuse_env): the layers need
# N42_IMPORT_ONCE=1 to share one import among many keys, and profile 1 accepts only
# N42_SYNC_ANCHOR=enforce, N42_SETTLEMENT_TAGS=split, N42_H2_IDENTIFY_PRIVATE=1 of the
# N42_* family, so every layer refuses to start.
#
# Every other N42_* variable is unset (profile 1 refuses the overrides); the ports
# stay off gov5's mixed-round ranges (307xx, 201xx, 21140+, 6210+).
set -u
REPO=$(cd "$(dirname "$0")/.." && pwd)
P1M_N=${P1M_N:-100}
P1M_E=${P1M_E:-4}
P1M_DIR=${P1M_DIR:-/data/n42-build/p1-many}
P1M_BIN=${P1M_BIN:-/data/n42-build/target-wt-gate5/release}
P1M_GENESIS_BASE=${P1M_GENESIS_BASE:-$REPO/crates/n42/qmdb-reth/testdata/profile1/gov5/V1/genesis_8s.json}
P1M_GENESIS=${P1M_GENESIS:-$P1M_DIR/genesis-$P1M_N.json}
P1M_P2P_BASE=${P1M_P2P_BASE:-31000}
P1M_EL_BASE=${P1M_EL_BASE:-22000}
P1M_CPUS=${P1M_CPUS:-0-98,100-226,228-255}
P1M_VAL_THREADS=${P1M_VAL_THREADS:-2}
P1M_RUST_LOG=${P1M_RUST_LOG:-info,n42=debug}
EL=$P1M_BIN/n42
VAL=$P1M_BIN/examples/h2_validator
KEYGEN=$P1M_BIN/examples/h2_keygen
G=$P1M_DIR/genesis.json
for v in $(compgen -e | /usr/bin/grep '^N42_'); do unset "$v"; done

p2p_port() { echo $((P1M_P2P_BASE + $1)); }
http_port() { echo $((P1M_EL_BASE + $1)); }
auth_port() { echo $((P1M_EL_BASE + 200 + $1)); }
devp2p_port() { echo $((P1M_EL_BASE + 300 + $1)); }
vdir() { echo "$P1M_DIR/v$1"; }
edir() { echo "$P1M_DIR/el$1"; }
layer_of() { echo $(($1 % P1M_E)); }
skipped() { case " ${P1M_SKIP:-} " in *" $1 "*) return 0;; esac; return 1; }
maddr() { echo "/ip4/127.0.0.1/tcp/$(p2p_port "$1")/p2p/$(cat "$(vdir "$1")/peer-id")"; }
# A process this run dir started; the bracket keeps pgrep from matching a shell.
val_re() { echo "^[${P1M_BIN:0:1}]${P1M_BIN:1}/examples/h2_validator --datadir $P1M_DIR/v[0-9]+/"; }
el_re() { echo "^[${P1M_BIN:0:1}]${P1M_BIN:1}/n42 node --datadir $P1M_DIR/el[0-9]+/"; }
port_busy() { ss -Hltn "sport = :$1" 2>/dev/null | /usr/bin/grep -q .; }
strip() { sed 's/\x1b\[[0-9;]*m//g' "$@"; }
rpc() { curl -s -m 5 -X POST -H 'content-type: application/json' \
  --data "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$2\",\"params\":$3}" "http://127.0.0.1:$1"; }
secret_of() { python3 -I -c "import hashlib,sys;print('0x00'+hashlib.sha256(f'n42-profile1-test-validator-{sys.argv[1]}'.encode()).hexdigest()[2:])" "$1"; }

cmd_genesis() {
  local out=${1:?out}
  [ -x "$KEYGEN" ] || { echo "missing $KEYGEN" >&2; exit 1; }
  local secrets=() i
  for i in $(seq 0 $((P1M_N - 1))); do secrets+=("$(secret_of "$i")"); done
  "$KEYGEN" --bls-public-key "${secrets[@]}" > "$out.pubkeys" || exit 1
  python3 -I - "$P1M_GENESIS_BASE" "$out.pubkeys" "$out" <<'PY' || exit 1
import hashlib, json, sys
base, pubs, out = sys.argv[1:4]
g = json.load(open(base))
g["config"]["chainId"] = 1409  # nodes started for a test take a throwaway id
keys = [l.strip() for l in open(pubs) if l.strip()]
v1 = g["config"]["hotstuff"]["validators"]
for i, entry in enumerate(v1):
    assert entry["blsKey"].lower() == keys[i].lower(), f"derivation differs from V1 at {i}"
vals = []
for i, key in enumerate(keys):
    if i < len(v1):
        vals.append(dict(v1[i]))
    else:
        addr = hashlib.sha256(f"n42-profile1-test-validator-address-{i}".encode()).hexdigest()[:40]
        vals.append({"address": "0x" + addr, "blsKey": key})
assert len({v["address"].lower() for v in vals}) == len(vals)
g["config"]["hotstuff"]["validators"] = vals
with open(out, "w") as f:
    json.dump(g, f, indent=2)
    f.write("\n")
n = len(vals); f_ = (n - 1) // 3
print(f"{out}: {n} validators, f = {f_}, quorum {n - f_}")
PY
  rm -f "$out.pubkeys"
}

cmd_init() {
  for b in "$EL" "$VAL" "$KEYGEN"; do [ -x "$b" ] || { echo "missing $b" >&2; exit 1; }; done
  [ -f "$P1M_GENESIS" ] || { echo "no $P1M_GENESIS: run genesis first" >&2; exit 1; }
  if pgrep -f "$(val_re)|$(el_re)" >/dev/null; then echo "processes of $P1M_DIR are running; down first" >&2; exit 1; fi
  mkdir -p "$P1M_DIR"
  local now; now=$(date -u +%s)
  if [ "${P1M_GENESIS_NOW:-1}" = 0 ]; then cp "$P1M_GENESIS" "$G"; now=$(python3 -I -c "import json,sys;print(int(json.load(open(sys.argv[1]))['timestamp'],16))" "$G"); else
  sed -E "s/^(\s*\"timestamp\": *\")0x[0-9a-fA-F]+(\")/\1$(printf '0x%x' "$now")\2/" "$P1M_GENESIS" > "$G"; fi
  diff <(sed '/"timestamp"/d' "$P1M_GENESIS") <(sed '/"timestamp"/d' "$G") >/dev/null \
    || { echo "genesis copy differs beyond timestamp" >&2; exit 1; }
  [ -f "$P1M_DIR/jwt.hex" ] || openssl rand -hex 32 > "$P1M_DIR/jwt.hex"
  local n; n=$(python3 -I -c "import json,sys;print(len(json.load(open(sys.argv[1]))['config']['hotstuff']['validators']))" "$G")
  [ "$n" = "$P1M_N" ] || { echo "genesis has $n validators, P1M_N=$P1M_N" >&2; exit 1; }
  echo "genesis : $G timestamp $now sha256 $(sha256sum "$G" | cut -c1-16), $n validators over $P1M_E layers"
  local e i d
  for e in $(seq 0 $((P1M_E - 1))); do
    d=$(edir "$e"); rm -rf "$d"; mkdir -p "$d"
    taskset -c "$P1M_CPUS" "$EL" init --datadir "$d/el" --chain "$G" > "$d/init.log" 2>&1 \
      || { echo "n42 init failed for layer $e: $d/init.log" >&2; exit 1; }
  done
  echo "genesis hash (n42 init): $(strip "$(edir 0)/init.log" | /usr/bin/grep -aoE 'hash=0x[0-9a-f]{64}' | tail -1)"
  for i in $(seq 0 $((P1M_N - 1))); do
    d=$(vdir "$i"); rm -rf "$d"; mkdir -p "$d"; chmod 700 "$d"
    ( umask 077
      secret_of "$i" | tr -d '\n' > "$d/bls.key"
      python3 -I -c "import hashlib,sys;print(hashlib.sha256(f'n42-profile1-rs-node-key-{sys.argv[1]}'.encode()).hexdigest(),end='')" "$i" > "$d/node.key" )
    "$KEYGEN" --libp2p-peer-id "$(cat "$d/node.key")" > "$d/peer-id" || exit 1
    : > "$d/.fresh-floor0"   # AM43: this key never signed here; the first up passes floor 0
  done
  echo "init: $P1M_N validator dirs, $P1M_E layers in $P1M_DIR"
}

# AM43 vote floor for validator dir $1 as arguments (none for a binary without
# the flag, or a validator with a vote log): P1M_VOTE_FLOOR, else 0 on the first start after init, else nothing.
vote_floor_args() {
  [ -n "${VF_OK:-}" ] || { VF_OK=no; "$VAL" --help 2>&1 | /usr/bin/grep -q -- --consensus.vote-floor && VF_OK=yes; }
  [ "$VF_OK" = yes ] || return 0
  [ ! -e "$1/consensus/vote-log.bin" ] || return 0
  if [ -n "${P1M_VOTE_FLOOR:-}" ]; then echo "--consensus.vote-floor $P1M_VOTE_FLOOR"
  elif [ -e "$1/.fresh-floor0" ]; then echo "--consensus.vote-floor 0"; fi
}

# The connection flag for a validator with the `--peer` arguments $@ (none for a
# binary that does not require one on profile 1): the allowlist when every peer
# is given with its id, else --p2p.open, which is for test networks only. Beside
# it, as in every test fleet: a floor from view reports is allowed.
p2p_flag() {
  "$VAL" --help 2>&1 | /usr/bin/grep -q -- --p2p.open || return 0
  local a flag=--p2p.open
  for a in "$@"; do
    case $a in --peer) ;; */p2p/?*) flag=--p2p.allowlist ;; *) flag=--p2p.open; break ;; esac
  done
  echo "$flag"
  if "$VAL" --help 2>&1 | /usr/bin/grep -q -- --consensus.floor-from-reports; then echo "--consensus.floor-from-reports"; fi
}

# Refuses to start a round on a nearly full disk: on 2026-11-25 /data reached
# 100% mid-round and two members died (MDBX I/O error, ENOSPC on a state save).
need_free_disk() {
  local dir=$1 min_gb=${P1_MIN_FREE_GB:-50} free
  free=$(df -BG --output=avail "$dir" 2>/dev/null | awk 'NR==2{gsub("G","");print $1}')
  if [ -n "$free" ] && [ "$free" -lt "$min_gb" ]; then
    echo "refusing to start: ${free} GB free under $dir, need ${min_gb} (P1_MIN_FREE_GB)" >&2; exit 1
  fi
}

cmd_up() {
  need_free_disk "$(dirname "${P1M_DIR}")"
  [ -f "$G" ] || { echo "no $G: init first" >&2; exit 1; }
  if pgrep -f "$(val_re)|$(el_re)" >/dev/null; then echo "processes of $P1M_DIR are running" >&2; exit 1; fi
  local e i p d
  for e in $(seq 0 $((P1M_E - 1))); do
    for p in $(http_port "$e") $(auth_port "$e") $(devp2p_port "$e"); do
      port_busy "$p" && { echo "port $p (layer $e) is in use; refusing to start" >&2; exit 1; }
    done
  done
  for i in $(seq 0 $((P1M_N - 1))); do
    skipped "$i" && continue
    for p in $(p2p_port "$i") $((1000 + $(p2p_port "$i"))); do
      port_busy "$p" && { echo "port $p (validator $i) is in use; refusing to start" >&2; exit 1; }
    done
  done
  date -u +%Y%m%dT%H%M%S > "$P1M_DIR/run-tag"
  for e in $(seq 0 $((P1M_E - 1))); do
    d=$(edir "$e")
    N42_IMPORT_ONCE=1 setsid taskset -c "$P1M_CPUS" "$EL" node --datadir "$d/el" --chain "$G" \
      --authrpc.addr 127.0.0.1 --authrpc.port "$(auth_port "$e")" --authrpc.jwtsecret "$P1M_DIR/jwt.hex" \
      --http --http.addr 127.0.0.1 --http.port "$(http_port "$e")" --http.api eth,net,web3,txpool \
      --ipcdisable --port "$(devp2p_port "$e")" --discovery.port "$(devp2p_port "$e")" \
      --disable-discovery --no-persist-peers --max-inbound-peers 0 --max-outbound-peers 0 --disable-tx-gossip \
      --log.file.max-files 0 --color never \
      > "$d/el.log" 2>&1 < /dev/null &
  done
  for e in $(seq 0 $((P1M_E - 1))); do
    local ok=; d=$(edir "$e")
    for _ in $(seq 1 60); do /usr/bin/grep -aq "RPC auth server started" "$d/el.log" && { ok=1; break; }; sleep 1; done
    [ -n "$ok" ] || { echo "layer $e did not start: $d/el.log" >&2; tail -5 "$d/el.log" >&2; exit 1; }
  done
  VF_OK=no; "$VAL" --help 2>&1 | /usr/bin/grep -q -- --consensus.vote-floor && VF_OK=yes
  local addrs=(); for i in $(seq 0 $((P1M_N - 1))); do addrs+=("$(maddr "$i")"); done
  local extra=() x; for x in ${P1M_EXTRA_PEERS:-}; do extra+=(--peer "$x"); done
  for i in $(seq 0 $((P1M_N - 1))); do
    skipped "$i" && continue
    local peers=() j; d=$(vdir "$i"); e=$(layer_of "$i")
    for j in $(seq 0 $((P1M_N - 1))); do [ "$j" = "$i" ] || skipped "$j" || peers+=(--peer "${addrs[$j]}"); done
    peers+=("${extra[@]}")
    peers+=($(p2p_flag "${peers[@]}"))
    local floor; floor=$(vote_floor_args "$d")
    # shellcheck disable=SC2086
    RUST_LOG=$P1M_RUST_LOG setsid taskset -c "$P1M_CPUS" "$VAL" --datadir "$d/consensus" \
      --chain "$G" --index "$i" --bls-key-file "$d/bls.key" --node-key "$d/node.key" \
      --el "http://127.0.0.1:$(auth_port "$e")" --el-rpc "http://127.0.0.1:$(http_port "$e")" --jwt "$P1M_DIR/jwt.hex" \
      --listen "/ip4/127.0.0.1/tcp/$(p2p_port "$i")" --worker-threads "$P1M_VAL_THREADS" --propose "${peers[@]}" $floor \
      > "$d/v.log" 2>&1 < /dev/null &
    rm -f "$d/.fresh-floor0"
  done
  sleep 5
  echo "up: $(pgrep -fc "$(el_re)") layers, $(pgrep -fc "$(val_re)") validators"
}

REFUSAL_RE='refus|profile 1:|profile-1|BAD BLOCK|bad block|conflicting commit|safety halt|SAFETY HALT|invalid block|InvalidBlock'
BENIGN_RE='batched (commit )?vote refused.*view mismatch|Connection refused|connection refused|failed to dial|Failed to dial|OutgoingConnectionError|eth_getProof refused'

cmd_status() {
  local e i d
  for e in $(seq 0 $((P1M_E - 1))); do
    local h hh
    h=$(rpc "$(http_port "$e")" eth_blockNumber '[]' | python3 -I -c "import sys,json;print(int(json.load(sys.stdin)['result'],16))" 2>/dev/null)
    hh=$(rpc "$(http_port "$e")" eth_getBlockByNumber '["latest",false]' | python3 -I -c "import sys,json;print(json.load(sys.stdin)['result']['hash'])" 2>/dev/null)
    echo "layer $e: height ${h:--} head ${hh:--}"
  done
  local led=0 tmo=0 ref=0 voters=0 halts=0 silent=()
  for i in $(seq 0 $((P1M_N - 1))); do
    skipped "$i" && continue
    d=$(vdir "$i")
    local l t r v
    l=$(strip "$d/v.log" 2>/dev/null | /usr/bin/grep -ac 'built a block to propose')
    t=$(strip "$d/v.log" 2>/dev/null | /usr/bin/grep -ac 'n42.h2.node: view timed out')
    r=$(strip "$d/v.log" 2>/dev/null | /usr/bin/grep -aE "$REFUSAL_RE" | /usr/bin/grep -avEc "$BENIGN_RE")
    v=$(strip "$d/v.log" 2>/dev/null | /usr/bin/grep -ac 'sending vote to leader')
    led=$((led + l)); tmo=$((tmo + t)); ref=$((ref + r))
    if [ "$v" -gt 0 ]; then voters=$((voters + 1)); else silent+=("$i"); fi
    { [ -e "$d/consensus/safety-halt.json" ] || [ -e "$d/consensus/fork-evidence.json" ]; } && halts=$((halts + 1))
  done
  echo "validators: $(pgrep -fc "$(val_re)") alive, $voters voted (silent: ${silent[*]:-none}), views led $led, timeout lines $tmo, refusal lines $ref, halts $halts"
}

# Per view led: the leader's build, its PrepareQC and its commit, from its log.
cmd_timing() {
  local i
  for i in $(seq 0 $((P1M_N - 1))); do strip "$(vdir "$i")/v.log" | sed "s/^/$i /"; done | python3 -I -c '
import re, sys, statistics as st
from datetime import datetime
ts = re.compile(r"^(\d+) (\S+Z)\s")
view = re.compile(r"\bview[=: ]+(\d+)")
def t(s): return datetime.strptime(s[:26].rstrip("Z"), "%Y-%m-%dT%H:%M:%S.%f").timestamp()
ev = {}
for ln in sys.stdin:
    m = ts.match(ln); v = view.search(ln)
    if not m or not v: continue
    who, at, vw = int(m.group(1)), t(m.group(2)), int(v.group(1))
    for key, pat in (("build", "built a block to propose"), ("qc", "QC formed, entering pre-commit"), ("commit", "block committed!")):
        if pat in ln:
            ev.setdefault(vw, {}).setdefault(key, {})[who] = at
rows = []
for vw, e in sorted(ev.items()):
    if "build" not in e: continue
    leader, b = next(iter(e["build"].items()))
    q = e.get("qc", {}).get(leader); c = e.get("commit", {}).get(leader)
    rows.append((vw, leader, (q - b) * 1e3 if q else None, (c - b) * 1e3 if c else None))
qs = [r[2] for r in rows if r[2] is not None]; cs = [r[3] for r in rows if r[3] is not None]
leaders = {r[1] for r in rows}
print(f"views led {len(rows)} by {len(leaders)} distinct leaders")
for name, xs in (("build->PrepareQC ms", qs), ("build->commit ms", cs)):
    if xs:
        xs = sorted(xs)
        print(f"{name}: n {len(xs)} p50 {xs[len(xs)//2]:.0f} p90 {xs[int(len(xs)*0.9)]:.0f} max {xs[-1]:.0f}")
'
}

cmd_down() {
  local before; before=$(pgrep -fc "$(val_re)|$(el_re)")
  pkill -TERM -f "$(val_re)"
  for _ in $(seq 1 60); do pgrep -f "$(val_re)" >/dev/null || break; sleep 1; done
  pkill -TERM -f "$(el_re)"
  for _ in $(seq 1 240); do pgrep -f "$(el_re)" >/dev/null || break; sleep 1; done
  if pgrep -f "$(val_re)|$(el_re)" >/dev/null; then echo "STILL RUNNING after SIGTERM:"; pgrep -af "$(val_re)|$(el_re)" | cut -c1-150; exit 1; fi
  echo "down: all $before stopped"
}

case ${1:-} in
  genesis) shift; cmd_genesis "$@" ;;
  init) cmd_init ;;
  up) cmd_up ;;
  status) cmd_status ;;
  timing) cmd_timing ;;
  down) cmd_down ;;
  *) sed -n '2,32p' "$0"; exit 2 ;;
esac
