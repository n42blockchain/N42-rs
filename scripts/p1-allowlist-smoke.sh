#!/usr/bin/env bash
# Copyright (c) 2017-2025 N42 Contributors
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Profile-1 environment-allowlist smoke: four n42-rs members from scripts/profile1-round.sh on
# the default AM39 test genesis (DEVNET TEST KEYS ONLY), then
#   - every member process: no N42_* variable but N42_SYNC_ANCHOR=enforce / N42_SETTLEMENT_TAGS=split,
#     validator has --chain and no literal --bls-key, node has no debug in --http.api;
#   - member 3 stopped and snapshot-joined from member 0 (anchor read through n42Engine_blocksByRange);
#   - short-lived negative starts a-i (refusal names the variable/flag and not its value, exit != 0);
#   - headers equal on every live RPC (block 1..pivot-1 are absent on the snapshot-joined member).
# Run it under the devnet round lock, with a hard timeout:
#   P1_BIN=<release dir> setsid flock -o <round.lock> timeout 2400 bash scripts/p1-allowlist-smoke.sh
# P1_ALLOW_ROOT (result/scratch dir), P1_PORT_OFFSET (60), P1_CPUS override.
# SMOKE_OFFLINE=1 re-evaluates the kept negative-check outputs in $P1_ALLOW_ROOT/neg without starting anything.
set -u
for v in $(compgen -e | /usr/bin/grep '^N42_'); do unset "$v"; done
WT=$(cd "$(dirname "$0")/.." && pwd)
ROOT=${P1_ALLOW_ROOT:-/data/n42-build/audit-notes/devnet/p1allow}
export P1_DIR=$ROOT/run P1_PORT_OFFSET=${P1_PORT_OFFSET:-60} P1_CPUS=${P1_CPUS:-192-226,228-255}
: "${P1_BIN:?set P1_BIN to the release dir}"; export P1_BIN
unset P1_GENESIS
export P1_MEMBERS="0 1 2 3"
SCRIPT=$WT/scripts/profile1-round.sh
OFFLINE=${SMOKE_OFFLINE:-0}
OUT=$ROOT/result.txt; [ "$OFFLINE" = 1 ] && OUT=$ROOT/offline-result.txt
NEG=$ROOT/neg
FAIL=0
say() { echo "$*" | tee -a "$OUT"; }
fail() { say "FAIL: $*"; FAIL=1; }
: > "$OUT"
EL=$P1_BIN/n42; VAL=$P1_BIN/examples/h2_validator; INIT=$P1_BIN/n42-init-snapshot
# the five ports of member i (offset 60; members 0,1 are shifted by 12)
sh_of() { [ "$1" -lt 2 ] && echo 12 || echo 0; }
http() { echo $((20200 + $1 + $(sh_of "$1"))); }
auth() { echo $((20400 + $1 + $(sh_of "$1"))); }
mine_re() { echo "^$P1_BIN/(n42 node --datadir|examples/h2_validator --datadir) $P1_DIR/m[0-9]/"; }
cleanup() {
  local p
  for p in $(pgrep -f "^$P1_BIN/examples/h2_validator --datadir $P1_DIR/m[0-9]/"); do kill -TERM "$p" 2>/dev/null; done
  sleep 5
  for p in $(pgrep -f "^$P1_BIN/n42 node --datadir $P1_DIR/m[0-9]/"); do kill -TERM "$p" 2>/dev/null; done
}
neg() { # neg <tag> <name regex> <value token> -- cmd...   (own scratch dir NEG/<tag>)
  local tag=$1 name=$2 val=$3; shift 4
  local log=$NEG/$tag.log rc
  if [ "$OFFLINE" = 1 ]; then rc=$(cat $NEG/$tag.rc); else
    timeout 90 "$@" > "$log" 2>&1 < /dev/null; rc=$?; echo $rc > $NEG/$tag.rc; fi
  neg_eval "$tag" "$name" "$val" "$rc" "$log"
}
# The refusal line must name the variable/flag; the value is looked for as a literal token only
# (for example N42_STATE_READ_QMDB=1), never as a bare character or a word of the message.
neg_eval() {
  local tag=$1 name=$2 val=$3 rc=$4 log=$5
  local line; line=$(sed 's/\x1b\[[0-9;]*m//g' "$log" | /usr/bin/grep -aiE "$name" | head -n 1)
  # A refusal line that carries the value (a key, for tag d) is never echoed: only that it did.
  if [ -n "$val" ] && echo "$line" | /usr/bin/grep -qF -- "$val"; then
    say "neg $tag rc=$rc: [refusal line withheld: it contains the value]"
    fail "neg $tag: refusal prints the value (not shown here)"
  else
    say "neg $tag rc=$rc: $line"
  fi
  { [ "$rc" != 0 ] && [ "$rc" != 124 ]; } || fail "neg $tag exit $rc"
  [ -n "$line" ] || fail "neg $tag: no refusal line naming $name"
}
if [ "$OFFLINE" = 1 ]; then
  neg_eval a N42_PROFILE 'N42_PROFILE=x22' "$(cat $NEG/a.rc)" $NEG/a.log
  neg_eval b N42_STATE_READ_QMDB 'N42_STATE_READ_QMDB=1' "$(cat $NEG/b.rc)" $NEG/b.log
  neg_eval c chain '' "$(cat $NEG/c.rc)" $NEG/c.log
  neg_eval d bls-key "$(sed s/^0x// $ROOT/run/m0/bls.key)" "$(cat $NEG/d.rc)" $NEG/d.log
  neg_eval e 'debug|http.api' '' "$(cat $NEG/e.rc)" $NEG/e.log
  neg_eval f N42_STATE_READ_QMDB 'N42_STATE_READ_QMDB=1' "$(cat $NEG/f.rc)" $NEG/f.log
  neg_eval g N42_STATE_READ_QMDB 'N42_STATE_READ_QMDB=1' "$(cat $NEG/g.rc)" $NEG/g.log
  neg_eval h TWIG_NO_SIMD 'TWIG_NO_SIMD=0' "$(cat $NEG/h.rc)" $NEG/h.log
  iref=$(sed 's/\x1b\[[0-9;]*m//g' $NEG/i.log | /usr/bin/grep -aiE 'environment variable .* is not allowed' | head -n 1)
  say "neg i (TWIG_NO_SIMD=1) refusal lines: [${iref}]"; [ -z "$iref" ] || fail "neg i refused TWIG_NO_SIMD=1"
  [ $FAIL = 0 ] && say "OFFLINE RESULT PASS" || say "OFFLINE RESULT FAIL"
  exit $FAIL
fi
trap cleanup EXIT
trap 'exit 1' TERM INT

say "start $(date -u +%FT%TZ) commit $(git -C $WT rev-parse HEAD)"
say "$(sha256sum $EL $INIT $VAL $P1_BIN/examples/h2_keygen)"
# ports must be free (members 0..3 only; offset 60)
for i in 0 1 2 3; do for p in $(http $i) $(auth $i); do ss -Hltn "sport = :$p" | /usr/bin/grep -q . && { fail "port $p busy"; exit 1; }; done; done

rm -rf /data/n42-build/audit-notes/devnet/p1allow/run /data/n42-build/audit-notes/devnet/p1allow/neg
mkdir -p $NEG
"$SCRIPT" init 2>&1 | tee -a "$OUT"
GENHASH=$(/usr/bin/grep -aoE 'hash=0x[0-9a-f]{64}' $P1_DIR/m0/init.log | tail -1 | cut -d= -f2)
"$SCRIPT" up 2>&1 | tee -a "$OUT"

# 2. wait for 30 blocks on all four
t0=$(date +%s)
while :; do
  ok=1; hs=""
  for i in 0 1 2 3; do h=$(curl -s -m 5 -X POST -H 'content-type: application/json' --data '{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}' http://127.0.0.1:$(http $i) | python3 -I -c "import sys,json;print(int(json.load(sys.stdin)['result'],16))" 2>/dev/null || echo 0); hs="$hs $h"; [ "$h" -ge 30 ] || ok=0; done
  [ $ok = 1 ] && break
  [ $(( $(date +%s) - t0 )) -gt 1200 ] && { fail "30 blocks not reached:$hs"; break; }
  sleep 10
done
say "heights after wait (members 0..3):$hs"

# 3. environ and cmdline checks
envcheck() {
  local i=$1 p kind out
  for p in $(pgrep -f "$(mine_re | sed "s#m\[0-9\]#m$i#")"); do
    kind=$(tr '\0' '\n' < /proc/$p/cmdline | head -1 | sed 's#.*/##')
    out=$(tr '\0' '\n' < /proc/$p/environ | /usr/bin/grep '^N42_' | /usr/bin/grep -vxE 'N42_SYNC_ANCHOR=enforce|N42_SETTLEMENT_TAGS=split')
    # Names only: a stray N42_* variable's value could be a secret.
    out=$(echo "$out" | sed 's/=.*//' | tr '\n' ' ' | sed 's/ $//')
    say "env   m$i $kind pid $p: [${out}]"; [ -z "$out" ] || fail "env m$i $kind"
    if [ "$kind" = h2_validator ]; then
      c=$(tr '\0' ' ' < /proc/$p/cmdline)
      echo "$c" | /usr/bin/grep -q -- '--chain ' || fail "m$i validator lacks --chain"
      lit=$(echo "$c" | /usr/bin/grep -o -- '--bls-key [^ ]*')
      if [ -z "$lit" ]; then say "cmd   m$i validator literal --bls-key: none"; else say "cmd   m$i validator literal --bls-key: FOUND (value not printed)"; fail "literal bls key m$i"; fi
    else
      api=$(tr '\0' '\n' < /proc/$p/cmdline | /usr/bin/grep -A1 -x -- '--http.api' | tail -n 1)
      say "cmd   m$i n42 http.api=$api"; echo "$api" | /usr/bin/grep -q debug && fail "debug in http.api m$i"
    fi
  done
}
for i in 0 1 2 3; do
  n=$(pgrep -fc "$(mine_re | sed "s#m\[0-9\]#m$i#")"); say "m$i processes: $n"; [ "$n" = 2 ] || fail "m$i has $n processes"
  envcheck $i
done

# 4. snapshot-join: 4 validators only exist in the genesis, so there is no fifth key.
# Member 3 is stopped (quorum 3 of 4 keeps the chain going), then rejoins from member 0's snapshot.
P1_MEMBERS=3 "$SCRIPT" stop 2>&1 | tee -a "$OUT"
sleep 20
say "heights before join: $(for i in 0 1 2; do curl -s -m 5 -X POST -H 'content-type: application/json' --data '{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}' http://127.0.0.1:$(http $i) | python3 -I -c "import sys,json;print(int(json.load(sys.stdin)['result'],16))"; done | tr '\n' ' ')"
"$SCRIPT" snapshot-join 3 0 2>&1 | tee -a "$OUT"
# follow the head: member 3 within 3 blocks of member 1 for a stretch
okf=0
for _ in $(seq 1 90); do
  h1=$(curl -s -m 5 -X POST -H 'content-type: application/json' --data '{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}' http://127.0.0.1:$(http 1) | python3 -I -c "import sys,json;print(int(json.load(sys.stdin)['result'],16))" 2>/dev/null || echo 0)
  h3=$(curl -s -m 5 -X POST -H 'content-type: application/json' --data '{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}' http://127.0.0.1:$(http 3) | python3 -I -c "import sys,json;print(int(json.load(sys.stdin)['result'],16))" 2>/dev/null || echo 0)
  if [ "$h3" -gt 0 ] && [ $((h1 - h3)) -le 3 ] && [ "$h3" -ge "$(cat $P1_DIR/snap-3/height)" ]; then okf=$((okf+1)); [ $okf -ge 4 ] && break; else okf=0; fi
  sleep 10
done
say "join follow: m1=$h1 m3=$h3 consecutive-ok=$okf pivot=$(cat $P1_DIR/snap-3/height)"; [ $okf -ge 4 ] || fail "member 3 did not follow the head"
P1_MEMBERS=3 "$SCRIPT" catchup 3 2>&1 | tee -a "$OUT"
say "join evidence logs: $(strip() { sed 's/\x1b\[[0-9;]*m//g' "$@"; }; strip $P1_DIR/m3/el.log | /usr/bin/grep -aiE 'anchor|snapshot' | head -n 5)"
envcheck 3
"$SCRIPT" status 2>&1 | tee -a "$OUT"

# 5. negative checks
G=$P1_DIR/genesis.json
mkdir -p $NEG/a $NEG/b $NEG/c $NEG/d $NEG/e
NODEARGS_PORTS() { echo --authrpc.addr 127.0.0.1 --authrpc.port $1 --authrpc.jwtsecret $P1_DIR/jwt.hex --http --http.addr 127.0.0.1 --http.port $2 --ipcdisable --port $3 --discovery.port $3 --disable-discovery; }
neg a N42_PROFILE 'N42_PROFILE=x22' -- env N42_PROFILE=x22 taskset -c $P1_CPUS $EL node --chain $G --datadir $NEG/a/el $(NODEARGS_PORTS 20591 20592 20593)
neg b N42_STATE_READ_QMDB 'N42_STATE_READ_QMDB=1' -- env N42_STATE_READ_QMDB=1 taskset -c $P1_CPUS $EL node --chain $G --datadir $NEG/b/el $(NODEARGS_PORTS 20594 20595 20596)
# (c) no --chain: --genesis/--validators/--chain-id only
echo '[]' > $NEG/c/validators.json
python3 -I -c "import hashlib;print('0x00'+hashlib.sha256(b'n42-profile1-negcheck-key').hexdigest()[2:],end='')" > $NEG/c/bls.key; chmod 600 $NEG/c/bls.key
neg c 'chain' '' -- taskset -c $P1_CPUS $VAL --datadir $NEG/c/cons --genesis $GENHASH --validators $NEG/c/validators.json --chain-id 1144 --index 0 --bls-key-file $NEG/c/bls.key --el http://127.0.0.1:20597 --jwt $P1_DIR/jwt.hex --listen /ip4/127.0.0.1/tcp/30790
# (d) literal --bls-key from the round's test keys
KEY=$(cat $P1_DIR/m0/bls.key)
neg d 'bls-key' "${KEY#0x}" -- taskset -c $P1_CPUS $VAL --datadir $NEG/d/cons --chain $G --index 0 --bls-key $KEY --el http://127.0.0.1:20598 --jwt $P1_DIR/jwt.hex --listen /ip4/127.0.0.1/tcp/30791
# (e) debug in --http.api
neg e 'debug|http.api' '' -- taskset -c $P1_CPUS $EL node --chain $G --datadir $NEG/e/el --http.api eth,debug $(NODEARGS_PORTS 20599 20600 20601)
# (f) n42 init with N42_STATE_READ_QMDB=1: refused, and no directory left at the fresh scratch path
rm -rf /data/n42-build/audit-notes/devnet/p1allow/neg/f-init /data/n42-build/audit-notes/devnet/p1allow/neg/g-snap
neg f N42_STATE_READ_QMDB 'N42_STATE_READ_QMDB=1' -- env N42_STATE_READ_QMDB=1 $EL init --datadir $NEG/f-init --chain $G
[ ! -e $NEG/f-init ] && say "neg f: no directory left at scratch path" || fail "neg f left $NEG/f-init"
B=$P1_DIR/snap-3/bundle; [ -d "$B" ] || B=$NEG/no-bundle
neg g N42_STATE_READ_QMDB 'N42_STATE_READ_QMDB=1' -- env N42_STATE_READ_QMDB=1 $INIT init --datadir $NEG/g-snap --chain $G --bundle $B
[ ! -e $NEG/g-snap ] && say "neg g: no directory left at scratch path" || fail "neg g left $NEG/g-snap"

# (h) TWIG_NO_SIMD=0 refused; (i) TWIG_NO_SIMD=1 gets past the env gate
mkdir -p $NEG/h $NEG/i
neg h TWIG_NO_SIMD 'TWIG_NO_SIMD=0' -- env TWIG_NO_SIMD=0 taskset -c $P1_CPUS $EL node --chain $G --datadir $NEG/h/el $(NODEARGS_PORTS 20602 20603 20604)
env TWIG_NO_SIMD=1 taskset -c $P1_CPUS $EL node --chain $G --datadir $NEG/i/el $(NODEARGS_PORTS 20605 20606 20607) > $NEG/i.log 2>&1 < /dev/null &
ipid=$!
sleep 10
if kill -0 $ipid 2>/dev/null; then ialive=alive; kill -TERM $ipid; wait $ipid 2>/dev/null; else ialive=exited; fi
iref=$(sed 's/\x1b\[[0-9;]*m//g' $NEG/i.log | /usr/bin/grep -aiE 'environment variable .* is not allowed' | head -n 1)
say "neg i (TWIG_NO_SIMD=1) $ialive; refusal lines: [${iref}]"
[ -z "$iref" ] || fail "neg i refused TWIG_NO_SIMD=1"

# 6. headers
H=$(python3 -I - $(http 0) $(http 1) $(http 2) $(http 3) <<'PY'
import json,sys,urllib.request
def h(p):
    r=urllib.request.Request(f"http://127.0.0.1:{p}",json.dumps({"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}).encode(),{"content-type":"application/json"})
    return int(json.load(urllib.request.urlopen(r,timeout=10))["result"],16)
print(min(h(p) for p in sys.argv[1:])-1)
PY
)
say "headers 0..$H (members 0-2 from 0; member 3, snapshot-joined, from 0 and from pivot+1 $(cat $P1_DIR/snap-3/height)):"
python3 -I - "$H" "$(cat $P1_DIR/snap-3/height)" $(http 0) $(http 1) $(http 2) $(http 3) <<'PY' 2>&1 | tee -a "$OUT"
import json, sys, urllib.request
to, pivot, ports = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3:]
def get(p, n):
    r = urllib.request.Request(f"http://127.0.0.1:{p}", json.dumps({"jsonrpc": "2.0", "id": 1, "method": "eth_getBlockByNumber", "params": [hex(n), False]}).encode(), {"content-type": "application/json"})
    b = json.load(urllib.request.urlopen(r, timeout=10)).get("result")
    return (b["hash"], b["stateRoot"], b["miner"], len(b["transactions"])) if b else None
bad = 0
for n in range(to + 1):
    # the joined member serves nothing from block 1 up to its pivot (the head it was initialised at)
    rows = [get(p, n) for p in (ports[:3] if 0 < n <= pivot else ports)]
    if len(set(rows)) != 1 or rows[0] is None:
        bad += 1; print(f"DIFF {n} {rows}")
# CP1 section 7 (docs/CP1_CHECKPOINT_START.md): bodies start at H+1, so the joined member answers
# eth_getBlockByNumber(H) with -32010 (not a null); real headers from headersFrom to H are served and
# equal the others'; n42_lowestAvailableBlock states the bounds.
def call(p, method, params):
    r = urllib.request.Request(f"http://127.0.0.1:{p}", json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode(), {"content-type": "application/json"})
    return json.load(urllib.request.urlopen(r, timeout=10))
m3 = ports[3]
low = call(m3, "n42_lowestAvailableBlock", []).get("result") or {}
hf = int(low.get("headersFrom", "0x0"), 16)
lo_ok = low.get("number") == hex(pivot + 1) and low.get("stateFrom") == hex(pivot) and hf >= 1
print(f"m3 n42_lowestAvailableBlock: number {low.get('number')} stateFrom {low.get('stateFrom')} headersFrom {low.get('headersFrom')} (want number {hex(pivot + 1)} stateFrom {hex(pivot)}): {'ok' if lo_ok else 'BAD'}")
bad += 0 if lo_ok else 1
err = call(m3, "eth_getBlockByNumber", [hex(pivot), False]).get("error") or {}
e_ok = err.get("code") == -32010
print(f"m3 eth_getBlockByNumber({pivot}) error code {err.get('code')} (want -32010): {'ok' if e_ok else 'BAD'}")
bad += 0 if e_ok else 1
hdr_bad = 0
for n in range(hf, pivot + 1):
    rows = []
    for p in (ports[0], ports[1], ports[2], m3):
        h = call(p, "eth_getHeaderByNumber", [hex(n)]).get("result")
        rows.append((h["hash"], h["stateRoot"]) if h else None)
    if len(set(rows)) != 1 or rows[0] is None:
        hdr_bad += 1; print(f"HDRDIFF {n} {rows}")
print(f"m3 eth_getHeaderByNumber {hf}..{pivot} equals members 0-2 (hash, stateRoot): {hdr_bad} differing")
bad += hdr_bad
print(f"headers checked 0..{to}: {bad} differing")
PY
/usr/bin/grep -aqE '^(DIFF|HDRDIFF)' "$OUT" && fail "header DIFF"
/usr/bin/grep -aq ': BAD$' "$OUT" && fail "CP1 section 7 header-section check"
/usr/bin/grep -aq '^headers checked 0\.\.[0-9]*: 0 differing' "$OUT" || fail "header check did not complete"
"$SCRIPT" status 2>&1 | tee -a "$OUT"
/usr/bin/grep -qE ' YES ' <("$SCRIPT" status 2>&1) && fail "halt"

# 7. down
"$SCRIPT" down 2>&1 | tee -a "$OUT"
if [ $FAIL = 0 ]; then
  say "RESULT PASS"
  rm -rf /data/n42-build/audit-notes/devnet/p1allow/run /data/n42-build/audit-notes/devnet/p1allow/neg/a/el /data/n42-build/audit-notes/devnet/p1allow/neg/b/el
else
  say "RESULT FAIL (datadirs kept)"
fi
