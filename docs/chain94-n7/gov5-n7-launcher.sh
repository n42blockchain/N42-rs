#!/usr/bin/env bash
# gov5 launcher for the 7-validator chain-94 cutover (pin 3fc75ccb). Derived from the rehearsed mxrp cut.sh
# (path 2, 2026-12-08); the gates below are the ones that run exercised. No key material is ever echoed.
#
# Operator settings (environment, all required unless a default is shown):
#   ROOT      directory that will hold node<i>/ datadirs (empty filesystem area, mode 700)
#   SRC       untouched replay target (holds chaindata/mdbx.dat and network.json); copied, never opened
#   GENESIS   genesis JSON path (secret file; read in place, never copied)
#   KEYS      JSON list of the validator BLS secrets, index = validator index (secret file; read in place)
#   KEYDIR    alternative to KEYS: a directory holding member<i>.key (hex, with or without 0x)
#   KEYVIEWS  KEY-VIEWS.md (holds the line MAX_SIGNED_VIEW=<n>)
#   PEERS     peers.txt: one multiaddr per line for the members run by the other operators. Every start, restart,
#             refloor and follower-start REFUSES a PEERS without at least one /ip4 or /dns line (N7 lesson: m0/m1 once
#             started with PEERS unset and could not reach rs/26). NO_PEERS=1 overrides, for the preparation stage only
#   DRY=1     start, restart, refloor and follower-start run every gate and print the peer count, then start nothing
#   BIN, DUMP default to the pinned binaries next to this file's release directory
#   IDX       node indexes this call acts on, e.g. IDX="0 1 2 3 4 5 6" (preparation) or IDX="0 1"
#   IP        listen address, default 127.0.0.1 (set the box's address for the live network)
#   COPY      reflink (default; needs XFS/Btrfs reflink) or plain
#   Ports: nodes 0 and 1 (gov5's own members) use TCP0+i / UDP0+i / HTTP0+i (30740, 30840, 20180).
#          Nodes 2-6 exist only in the preparation stage and use PTCP0+i / PUDP0+i / PHTTP0+i (32180, 32280, 20910),
#          so they never collide with the rs and n42-26 members that later take the member ports on the same host.
#   FORCE_INIT=1  let init proceed although an earlier ROOT (listed in <parent of ROOT>/.n7-roots) holds committed blocks
#
# Abort rule: if the aborted run committed NO block above the source head, delete nothing, make a new ROOT, init again
# and start with a new FLOOR above MAX_SIGNED_VIEW. If it committed ANY block, never re-init from the source (that would
# rebuild committed heights): keep the datadirs and use refloor.
#
# Verbs:
#   init            copy SRC into ROOT/node<i> for each IDX, write the node key and the validator key (umask 077)
#   start           FIRST start of a datadir: FLOOR=<F> is mandatory and must be > MAX_SIGNED_VIEW; refuses otherwise
#   restart         later start of the same datadir: takes no FLOOR; the vote record carries the floor.
#                   Refused unless the datadir holds FLOOR_SET (written by a successful first start) and is not SEALED
#   stop | status
#   export          write the CP1 bundle from RUNNING node0 into ROOT/bundle (must not exist)
#   refloor         after an abort: start an EXISTING, stopped, unsealed datadir again with a NEW FLOOR=<F>. F must be above
#                   MAX_SIGNED_VIEW, above the datadir's first-start floor and above every VIEW found in its own log
#                   (votes, proposals, timeouts, vote record). DRY=1 prints the check and starts nothing
#   maxviews        OUT=<file>: for each STOPPED node in IDX write "<key index> <max(journal, logs) + 1>" (hand-off input);
#                   the journal is read offline and read-only with hotstuff-inspect; fails if it cannot be read
#   check <i|all> <FLOOR>  run every gate of a first start without init or start: floor, key format, key in use,
#                   ports, peers, binary and export tool sha256, genesis chain id, source datadir. Writes nothing
#                   except lines appended to CHECK_LOG (if set). Gates that need an initialised datadir are SKIPPED by name
#   seal            hand-off: for each IDX verify pid gone, ports closed, datadir not open; then delete the
#                   validator key file from the keystore and write SEALED (a sealed node never starts again)
#   follower-init   BUNDLE=<dir>: init-snapshot a keyless follower in ROOT/follower
#   follower-start  start the keyless follower (refuses if its keystore holds any key)
set -euo pipefail
REL=/data/n42-build/release-chain94/gov5
BIN=${BIN:-$REL/n42-3fc75ccb}; BSHA=06807419019e857be5ae1d31523ba1503ef2f7a228a3e2e483cda858a91dad82
DUMP=${DUMP:-$REL/n42-reth-state-dump-3fc75ccb}; DSHA=aa60629bf0ccd207a4e862cbc02faa9fbcbb18157cb7e8e03840c05a627594d6
INSPECT=${INSPECT:-$REL/hotstuff-inspect-ab5b2f17}; ISHA=b7e350b428e8f66bed8173917a3fb156ff054887a72ba7759ca20fe7e6a0e1ae
: "${ROOT:?}" "${GENESIS:?}" "${KEYVIEWS:?}"; IP=${IP:-127.0.0.1}; COPY=${COPY:-reflink}; IDX=${IDX:-}
PEERS=${PEERS:-/dev/null}; MKID=${MKID:-$(dirname "$0")/mkid.py}
TCP0=${TCP0:-30740}; UDP0=${UDP0:-30840}; HTTP0=${HTTP0:-20180}; PTCP0=${PTCP0:-32180}; PUDP0=${PUDP0:-32280}; PHTTP0=${PHTTP0:-20910}
tcp_of(){ [ "$1" -lt 2 ] && echo $((TCP0+$1)) || echo $((PTCP0+$1)); }
udp_of(){ [ "$1" -lt 2 ] && echo $((UDP0+$1)) || echo $((PUDP0+$1)); }
http_of(){ [ "$1" -lt 2 ] && echo $((HTTP0+$1)) || echo $((PHTTP0+$1)); }
logmax(){ # highest VIEW of any kind in a datadir's node logs, rotated and compressed files included (0 if none)
  { find "$1/log" -maxdepth 1 -type f 2>/dev/null | while read -r lf; do zcat -f -- "$lf" 2>/dev/null || true; done |
    grep -a -o -E '"(view|lastVotedView|lastCommitVotedView|highestTimeoutView|sealReservedView|nextView)":[0-9]+' || true; } | cut -d: -f2 | sort -n | tail -1 | grep . || echo 0; }
journalmax(){ # highest VIEW in the persisted consensus record of a STOPPED datadir (read-only); fails if it cannot be read
  [ "$(sha256sum "$INSPECT" | cut -d' ' -f1)" = "$ISHA" ] || { echo "journal reader sha mismatch" >&2; return 1; }
  local o; o=$("$INSPECT" -require-state "$1" 2>&1) || { echo "$o" | tail -1 >&2; return 1; }
  o=$(echo "$o" | grep -o -E '^MAXVIEW=[0-9]+$' | tail -1 | cut -d= -f2); [ -n "$o" ] || { echo "no MAXVIEW line" >&2; return 1; }; echo "$o"; }
commits_in(){ grep -a -q -s 'block committed' "$1"/node*/log/n42.log; }
FTCP=${FTCP:-30749}; FUDP=${FUDP:-30849}; FHTTP=${FHTTP:-20189}
L=$ROOT/launcher.log; PIDS=$ROOT/pids; IDS=$ROOT/peerids
for v in $(compgen -e | grep '^N42_' || true); do unset "$v"; done; unset GODEBUG
say(){ echo "$(date '+%Y-%m-%d %H:%M:%S %Z') $*" | tee -a "$L"; }
die(){ say "REFUSED: $*"; exit 1; }
[ "$(sha256sum "$BIN" | cut -d' ' -f1)" = "$BSHA" ] || { echo "REFUSED: node binary sha mismatch" >&2; exit 1; }
if [ "${1:-}" = check ]; then L=${CHECK_LOG:-/dev/null}; else mkdir -p "$ROOT"; chmod 700 "$ROOT"; touch "$PIDS" "$IDS"; fi
addr_of(){ python3 -I -c "import json,sys;print(json.load(open(sys.argv[1]))['config']['hotstuff']['validators'][int(sys.argv[2])]['address'].lower())" "$GENESIS" "$1"; }
own_pid(){ local p; p=$(awk -v i="$1" '$1==i{print $2}' "$PIDS" | tail -1); [ -n "$p" ] || return 1
  kill -0 "$p" 2>/dev/null || return 1; [ "$(readlink -f /proc/$p/exe 2>/dev/null)" = "$(readlink -f "$BIN")" ] || return 1; echo "$p"; }
CHAINID=$(python3 -I -c "import json,sys;print(json.load(open(sys.argv[1]))['config']['chainId'])" "$GENESIS" 2>/dev/null || true)
key_user(){ # key_user <key file> [index in a JSON list]: print the pid of a running process that holds the same key under any path named on
  # its command line (a file, or <dir>/keystore/*). Compares content only; prints no key material.
  python3 -I - "$1" "${2:-}" <<'PY'
import json, os, sys
def norm(path):
    try:
        if os.path.getsize(path) > 256: return None
        t = open(path).read().strip().lower()
    except Exception: return None
    return t[2:] if t.startswith('0x') else t
if sys.argv[2]:
    want = json.load(open(sys.argv[1]))[int(sys.argv[2])].strip().lower()
    want = want[2:] if want.startswith('0x') else want
else:
    want = norm(sys.argv[1])
if not want: sys.exit(0)
me = os.getpid()
for pid in filter(str.isdigit, os.listdir('/proc')):
    if int(pid) in (me, os.getppid()): continue
    try: args = open('/proc/%s/cmdline' % pid, 'rb').read().split(b'\0')
    except Exception: continue
    for a in args:
        a = a.decode('utf-8', 'replace'); a = a.split('=', 1)[1] if a.startswith('--') and '=' in a else a
        cands = []
        if os.path.isfile(a): cands.append(a)
        elif os.path.isdir(os.path.join(a, 'keystore')):
            ks = os.path.join(a, 'keystore'); cands += [os.path.join(ks, f) for f in os.listdir(ks)]
        if any(norm(c) == want for c in cands): print(pid); sys.exit(0)
PY
}
rpc(){ curl -s -m 3 -X POST -H 'content-type: application/json' --data "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$2\",\"params\":[]}" "http://127.0.0.1:$1" || true; }
hex(){ { grep -o '"result":"0x[0-9a-fA-F]*"' || true; } | cut -d'"' -f4; }
maxv(){ { grep -o -E "^MAX_SIGNED_VIEW=[0-9]+" "$KEYVIEWS" || true; } | tail -1 | cut -d= -f2; }
floor_gate(){ # floor_gate <FLOOR or empty>: a first start needs FLOOR above MAX_SIGNED_VIEW
  local M F=$1; M=$(maxv); [ -n "$M" ] || die "no MAX_SIGNED_VIEW line in $KEYVIEWS"
  [ -n "$F" ] || die "FLOOR not set (first start needs FLOOR > MAX_SIGNED_VIEW $M)"
  [ "$F" -gt "$M" ] || die "FLOOR $F is not above MAX_SIGNED_VIEW $M"; }
ports_free(){ # ports_free <name> <port>...
  local n=$1 q; shift; for q in "$@"; do ss -ltnu | grep -q -E "[:.]$q\\b" && die "$n: port $q is already held"; done; return 0; }
dump_sha_ok(){ [ "$(sha256sum "$DUMP" | cut -d' ' -f1)" = "$DSHA" ] || die "export tool sha mismatch"; }
launch(){ # launch <name> <datadir> <tcp> <udp> <http> <own index or -> [extra args...]
  local n=$1 d=$2 t=$3 u=$4 h=$5 self=$6; shift 6
  for p in $(pgrep -f -- "--data.dir $d( |\$)" || true); do die "$n: pid $p already uses $d"; done
  ports_free "$n" "$t" "$u" "$h"
  local np; np=$(grep -c -E '^(/ip4/|/dns)' "$PEERS" 2>/dev/null || true); np=${np:-0}
  [ "$np" -gt 0 ] || [ "${NO_PEERS:-0}" = 1 ] || die "$n: PEERS ($PEERS) holds no /ip4 or /dns line (set PEERS to the other operators' peers file; NO_PEERS=1 only for the preparation stage)"
  [ "${DRY:-0}" = 1 ] && { say "$n DRY: gates passed ($np external peers from $PEERS), nothing started"; return 0; }
  local A=(--chain private --profile n42 --data.dir "$d" --p2p.no-discovery --p2p.local-ip "$IP" --p2p.host-ip "$IP"
           --p2p.tcp-port "$t" --p2p.udp-port "$u" --p2p.min-sync-peers 0 --p2p.identify-private
           --http --http.addr 127.0.0.1 --http.port "$h" --http.api eth,web3,net "$@")
  # every other gov5 node as a static peer (rehearsal lesson: a missing static peer is pruned every 2 min)
  while read -r j id; do [ "$j" = "$self" ] && continue; A+=(--p2p.peer "/ip4/$IP/tcp/$(tcp_of "$j")/p2p/$id"); done < "$IDS"
  while read -r line; do case "$line" in /ip4/*|/dns*) A+=(--p2p.peer "$line");; esac; done < "$PEERS"
  TZ=UTC setsid "$BIN" "${A[@]}" >>"$d/run.log" 2>>"$d/run.err" </dev/null &
  sleep 3; local pid=""
  for p in $(pgrep -f -- "--data.dir $d( |\$)" || true); do [ "$(readlink -f /proc/$p/exe 2>/dev/null)" = "$(readlink -f "$BIN")" ] && pid=$p; done
  [ -n "$pid" ] || die "$n: node process not found (see $d/run.err)"
  sed -i "/^$n /d" "$PIDS"; echo "$n $pid" >> "$PIDS"; say "$n started pid $pid"; }
start_validator(){ # start_validator <i> <floor or empty>
  local i=$1 f=$2 d=$ROOT/node$1
  [ -d "$d" ] || die "node $i not initialised"; [ ! -e "$d/SEALED" ] || die "node $i is SEALED (handed off)"
  own_pid "$i" >/dev/null && { say "node $i already running"; return 0; }
  [ "$(ls "$d/keystore" | wc -l)" = 1 ] || die "node $i keystore must hold exactly one key"
  local u; u=$(key_user "$(ls "$d"/keystore/*)"); [ -z "$u" ] || die "node $i: a copy of its key is in use by pid $u"
  local X=(--engine.miner --engine.etherbase "$(addr_of "$i")")
  [ -n "$f" ] && X+=(--consensus.vote-floor "$f")
  launch "$i" "$d" "$(tcp_of "$i")" "$(udp_of "$i")" "$(http_of "$i")" "$i" "${X[@]}"
  [ -n "$f" ] && [ "${DRY:-0}" != 1 ] && echo "$f" >> "$d/FLOOR_SET"; return 0; }
case ${1:-} in
init)
  : "${SRC:?}"; [ -n "${KEYS:-}${KEYDIR:-}" ] || die "set KEYS or KEYDIR"; [ -n "$IDX" ] || die "IDX not set"; [ -f "$MKID" ] || die "mkid.py not found ($MKID)"
  REG=$(dirname "$ROOT")/.n7-roots; touch "$REG"
  while read -r r; do [ "$r" = "$ROOT" ] && continue; [ -d "$r" ] || continue
    if commits_in "$r"; then [ "${FORCE_INIT:-0}" = 1 ] || die "earlier run $r holds committed blocks: do not re-init from the source, use refloor there (FORCE_INIT=1 overrides)"; say "FORCE_INIT: earlier run $r holds committed blocks"; fi
  done < "$REG"
  grep -q -x -F "$ROOT" "$REG" || echo "$ROOT" >> "$REG"
  for i in $IDX; do [ ! -e "$ROOT/node$i" ] || die "$ROOT/node$i exists"
    if [ -n "${KEYDIR:-}" ]; then [ -s "$KEYDIR/member$i.key" ] || die "missing key file $KEYDIR/member$i.key"
      u=$(key_user "$KEYDIR/member$i.key"); [ -z "$u" ] || die "key $i is in use by pid $u"; fi; done
  for i in $IDX; do d=$ROOT/node$i
    mkdir -p "$d/chaindata" "$d/keystore"; chmod 700 "$d" "$d/keystore"
    if [ "$COPY" = reflink ]; then cp --reflink=always "$SRC/chaindata/mdbx.dat" "$d/chaindata/"; else cp --sparse=always "$SRC/chaindata/mdbx.dat" "$d/chaindata/"; fi
    cp "$SRC/network.json" "$d/"
    echo "$i $(python3 -I "$MKID" "$d/network-keys")" >> "$IDS"
    ( umask 077; python3 -I - "${KEYS:-}" "$i" "$d/keystore/bls_$(addr_of "$i").key" "${KEYDIR:-}" <<'PY'
import json, sys
i = int(sys.argv[2])
k = open('%s/member%d.key' % (sys.argv[4], i)).read().strip() if sys.argv[4] else json.load(open(sys.argv[1]))[i]
open(sys.argv[3], 'w').write(k[2:] if k.startswith('0x') else k)
PY
    ); say "node $i initialised from $SRC ($COPY copy)"; done
  say "gov5 peer lines: $(while read -r j id; do printf '/ip4/%s/tcp/%s/p2p/%s ' "$IP" "$(tcp_of "$j")" "$id"; done < "$IDS")" ;;
start)
  [ -n "$IDX" ] || die "IDX not set"; floor_gate "${FLOOR:-}"; F=$FLOOR; M=$(maxv)
  for i in $IDX; do [ ! -e "$ROOT/node$i/FLOOR_SET" ] || die "node $i was started before: use restart"; done
  say "first start, floor $F (MAX_SIGNED_VIEW $M), nodes: $IDX"; for i in $IDX; do start_validator "$i" "$F"; done ;;
restart)
  [ -n "$IDX" ] || die "IDX not set"; [ -z "${FLOOR:-}" ] || die "restart takes no FLOOR (the vote record carries it)"
  for i in $IDX; do [ -e "$ROOT/node$i/FLOOR_SET" ] || die "node $i has no FLOOR_SET: its first start must use start with FLOOR"; done
  for i in $IDX; do say "restart node $i (floor on file $(tail -1 "$ROOT/node$i/FLOOR_SET"))"; start_validator "$i" ""; done ;;
refloor)
  [ -n "$IDX" ] || die "IDX not set"; M=$(maxv); [ -n "$M" ] || die "no MAX_SIGNED_VIEW line in $KEYVIEWS"
  F=${FLOOR:-}; [ -n "$F" ] || die "refloor needs FLOOR"
  for i in $IDX; do d=$ROOT/node$i
    [ -e "$d/FLOOR_SET" ] || die "node $i never had a floored start: use start"; [ ! -e "$d/SEALED" ] || die "node $i is SEALED"
    own_pid "$i" >/dev/null && die "node $i is running: stop it first"
    old=$(sort -n "$d/FLOOR_SET" | tail -1); lm=$(logmax "$d"); need=$M; [ "$old" -gt "$need" ] && need=$old; [ "$lm" -gt "$need" ] && need=$lm
    jm=$(journalmax "$d" 2>"$ROOT/maxviews.err") || die "node $i: journal not readable ($(tail -1 "$ROOT/maxviews.err" | cut -c1-160))"; [ "$jm" -gt "$need" ] && need=$jm
    say "refloor check node $i: MAX_SIGNED_VIEW $M, floor on file $old, highest VIEW in its journal $jm and logs $lm -> FLOOR must be > $need; given $F"
    [ "$F" -gt "$need" ] || die "node $i: FLOOR $F is not above $need"; done
  [ "${DRY:-0}" = 1 ] && { say "refloor DRY: checks passed, nothing started"; exit 0; }
  for i in $IDX; do start_validator "$i" "$F"; done ;;
stop)
  for i in ${IDX:-follower}; do p=$(own_pid "$i") && { kill -TERM "$p"; say "$i: SIGTERM $p"; } || say "$i: not running"; done
  for i in ${IDX:-follower}; do w=0; while own_pid "$i" >/dev/null; do [ $w -ge 300 ] && die "$i did not exit in 300 s"; sleep 2; w=$((w+2)); done; done
  for i in ${IDX:-follower}; do case $i in follower) d=$ROOT/follower; P="$FTCP|$FUDP|$FHTTP";; *) d=$ROOT/node$i; P="$(tcp_of "$i")|$(udp_of "$i")|$(http_of "$i")";; esac
    [ -z "$(pgrep -f -- "--data.dir $d( |\$)" || true)" ] || die "$i: a process still uses $d"
    ss -ltnu | grep -q -E "[:.]($P)\b" && die "$i: a port is still listening"; done
  say "stopped: ${IDX:-follower} (no process on the datadir, ports closed)" ;;
status)
  for i in $IDX; do p=$(own_pid "$i" || echo -); h=$(rpc "$(http_of "$i")" eth_blockNumber | hex); pc=$(rpc "$(http_of "$i")" net_peerCount | hex)
    echo "node $i pid=$p height=$([ -n "$h" ] && echo $((h)) || echo -) peers=$([ -n "$pc" ] && echo $((pc)) || echo -) sealed=$([ -e "$ROOT/node$i/SEALED" ] && echo yes || echo no)"; done ;;
export)
  dump_sha_ok
  B=$ROOT/bundle; [ ! -e "$B" ] || die "$B exists"; own_pid 0 >/dev/null || die "export needs RUNNING node0"
  mkdir -p "$B"; "$DUMP" -datadir "$ROOT/node0/chaindata" -chain-id "${CHAINID:?no chainId in genesis}" -bundle "$B" > "$ROOT/export.out" 2>&1 || { tail -3 "$ROOT/export.out"; die "export failed"; }
  say "export: $(tail -1 "$ROOT/export.out" | cut -c1-240)"; ( cd "$B" && sha256sum * ) | tee "$ROOT/bundle.sha256" ;;
seal)
  [ -n "$IDX" ] || die "IDX not set"
  for i in $IDX; do d=$ROOT/node$i
    own_pid "$i" >/dev/null && die "node $i still running"
    [ -z "$(pgrep -f -- "--data.dir $d( |\$)" || true)" ] || die "node $i: a process still uses $d"
    ss -ltnu | grep -q -E ":($(tcp_of "$i")|$(udp_of "$i")|$(http_of "$i"))\b" && die "node $i: a port is still listening"
    fuser -s "$d/chaindata/mdbx.dat" 2>/dev/null && die "node $i: chaindata still open"
    rm -f -- "$d"/keystore/bls_*.key; date > "$d/SEALED"; say "node $i SEALED: pid gone, ports closed, key file removed"; done ;;
check)
  W=${2:?check <i|all> <FLOOR>}; CF=${3:?check <i|all> <FLOOR>}; [ "$W" = all ] && W="0 1 2 3 4 5 6"; bad=0
  g(){ # g <gate name> <command...>: run one gate in a subshell, print PASS or FAIL with its reason
    local name=$1 out; shift
    if out=$( ( "$@" ) 2>&1 ); then say "check PASS  $name${out:+ ($(echo "$out" | tail -1 | cut -c1-160))}"
    else say "check FAIL  $name: $(echo "$out" | tail -1 | sed 's/^.*REFUSED: //' | cut -c1-200)"; bad=1; fi; }
  skip(){ say "check SKIPPED (needs init)  $1"; }
  say(){ echo "$(date '+%Y-%m-%d %H:%M:%S %Z') $*" | tee -a "$L" >&2; }
  key_format(){ python3 -I - "${KEYS:-}" "$1" "${KEYDIR:-}" <<'PY'
import json, os, re, stat, sys
i = int(sys.argv[2])
if sys.argv[3]:
    path = '%s/member%d.key' % (sys.argv[3], i); k = open(path).read().strip()
else:
    path = sys.argv[1]; k = json.load(open(path))[i].strip()
if stat.S_IMODE(os.stat(path).st_mode) & 0o077: sys.exit('REFUSED: key file mode is wider than 0600')
if not re.fullmatch(r'(0x)?[0-9a-fA-F]{64}', k): sys.exit('REFUSED: key %d is not 64 hex digits' % i)
PY
  }
  key_free(){ local u; if [ -n "${KEYDIR:-}" ]; then u=$(key_user "$KEYDIR/member$1.key"); else u=$(key_user "$KEYS" "$1"); fi
    [ -z "$u" ] || die "key $1 is in use by pid $u"; }
  node_bin(){ echo "sha256 ${BSHA:0:16}"; }   # verified at the top of every call
  chain_gate(){ [ -n "$CHAINID" ] || die "no chainId in the genesis"
    local n; n=$(python3 -I -c "import json,sys;print(len(json.load(open(sys.argv[1]))['config']['hotstuff']['validators']))" "$GENESIS") || die "no validator list in the genesis"
    [ "$n" = 7 ] || die "genesis has $n validators, want 7"; echo "chain id $CHAINID, 7 validators"; }
  src_gate(){ : "${SRC:?SRC not set}"; [ -s "$SRC/chaindata/mdbx.dat" ] && [ -s "$SRC/network.json" ] || die "source datadir $SRC lacks chaindata/mdbx.dat or network.json"
    [ -z "$(pgrep -f -- "--data.dir $SRC( |\$)" || true)" ] || die "a process uses the source datadir"; echo "$(stat -c %s "$SRC/chaindata/mdbx.dat") bytes"; }
  peers_gate(){ [ "$PEERS" = /dev/null ] && { echo "no PEERS file: gov5 nodes only (preparation stage)"; return 0; }
    [ -r "$PEERS" ] || die "PEERS file $PEERS is not readable"; echo "$(grep -c -E '^/(ip4|dns)' "$PEERS" || true) external peer lines"; }
  say "check: nodes $W, FLOOR $CF, launcher sha256 $(sha256sum "$0" | cut -c1-16)"
  g "floor above MAX_SIGNED_VIEW" floor_gate "$CF"
  g "node binary sha256" node_bin; g "export tool sha256" dump_sha_ok
  g "journal reader sha256" bash -c '[ "$(sha256sum "$0" | cut -d" " -f1)" = "$1" ]' "$INSPECT" "$ISHA"
  g "genesis chain id and validator set" chain_gate; g "source datadir present and not in use" src_gate; g "peers file" peers_gate
  [ -n "${KEYS:-}${KEYDIR:-}" ] || { say "check FAIL  keys: set KEYS or KEYDIR"; bad=1; }
  for i in $W; do
    if [ -n "${KEYS:-}${KEYDIR:-}" ]; then g "key $i format and file mode" key_format "$i"; g "key $i not in use by another process" key_free "$i"; fi
    g "node $i ports $(tcp_of "$i")/$(udp_of "$i")/$(http_of "$i") free" ports_free "$i" "$(tcp_of "$i")" "$(udp_of "$i")" "$(http_of "$i")"
    g "node $i validator address in the genesis" addr_of "$i"
    if [ -d "$ROOT/node$i" ]; then g "node $i datadir state" bash -c '[ ! -e "$0/SEALED" ] && [ ! -e "$0/FLOOR_SET" ] && [ "$(ls "$0/keystore" | wc -l)" = 1 ]' "$ROOT/node$i"
    else skip "node $i: datadir initialised, keystore holds exactly one key, not SEALED, no earlier floored start, gov5 peer ids"; fi
  done
  [ "$bad" = 0 ] && { say "check RESULT: all gates passed or skipped; nothing started"; exit 0; }
  say "check RESULT: REFUSED; nothing started"; exit 1 ;;
maxviews)
  # per key: max(journal, logs) + 1; format "<key index> <view>" (rs N7_MAXV). The journal is the record; the logs are
  # a cross-check. Fails, with no file written, if a node still runs or its journal cannot be read.
  [ -n "$IDX" ] || die "IDX not set"; O=${OUT:?set OUT=<file>}; [ ! -e "$O" ] || die "$O exists"; T=""
  for i in $IDX; do d=$ROOT/node$i; [ -d "$d" ] || die "node $i not initialised"
    own_pid "$i" >/dev/null && die "node $i is still running: stop it first"
    j=$(journalmax "$d" 2>"$ROOT/maxviews.err") || die "node $i: journal not readable ($(tail -1 "$ROOT/maxviews.err" | cut -c1-160))"
    g=$(logmax "$d"); m=$j; [ "$g" -gt "$m" ] && m=$g
    say "maxviews key $i: journal $j, logs $g -> $((m+1))$([ "$g" -gt "$j" ] && echo '  WARNING: the logs are above the journal')"
    T="$T$i $((m+1))"$'\n'; done
  printf '%s' "$T" > "$O"; cat "$O" ;;
follower-init)
  : "${BUNDLE:?}"; d=$ROOT/follower; [ ! -e "$d" ] || die "$d exists"
  "$BIN" init-snapshot --chain private --profile n42 --data.dir "$d" --bundle "$BUNDLE" "$GENESIS" > "$ROOT/follower-init.out" 2>&1 || { tail -3 "$ROOT/follower-init.out"; die "init-snapshot failed"; }
  [ -f "$MKID" ] && python3 -I "$MKID" "$d/network-keys" >/dev/null; say "follower: $(tail -1 "$ROOT/follower-init.out" | cut -c1-240)" ;;
follower-start)
  d=$ROOT/follower; [ -d "$d" ] || die "follower not initialised"; [ -z "$(ls "$d/keystore" 2>/dev/null)" ] || die "follower has a key"
  launch follower "$d" "$FTCP" "$FUDP" "$FHTTP" - ;;
*) sed -n 2,30p "$0"; exit 2 ;;
esac
