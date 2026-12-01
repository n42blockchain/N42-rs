#!/bin/bash
# The mxevm round runner (mxevm-plan.md), started by mxevm-arm.sh under the round lock:
#   flock -o .round.lock env MX_LOCKED=1 mxevm-run.sh <round> <T0 epoch>
# Config: mxevm.conf. Order C, A, B; a failure in C or A stops the round (trigger file am35-trigger/<round>-stop,
# which every client watches: it stops its members and reports).
# Times from T0 (leg C chain, genesis timestamp T0) and TA = T0 + 14m (legs A/B chain, genesis timestamp TA):
#   T0+10s     rs members up on genesis-c (fallback env on member FB_RS_MEMBER); gov5 0 + follower, n42-26 3, 4 at T0
#   T0+4m/5m/6m  restart one member per client: rs 1 (SIGTERM + up), gov5 0, n42-26 3
#   T0+10m     leg C check (>= 60 blocks; hash + parentBeaconRoot on six RPCs; leaders; rejoin; link errors)
#   T0+11m     every client stops its leg-C members (SIGTERM)
#   TA+10s     rs members up on genesis-ab (fallback env as leg C); others at TA
#   TA+1m      background plain transfers MXE_BG_RATE tx/s over the five RPCs (mx-load.sh) to TA+28m
#   TA+2m      leg A: mx-evm-load.py through rs member 1's RPC; then mx-evm-check.py on every RPC (saved: snap 1)
#   TA+13m     every client stops its members (SIGTERM); TA+14m restarts them WITHOUT any fallback env
#   TA+16m     leg B case S1: X1 = rs 1, X2 = gov5 0, X3 = n42-26 3   (mxevm-legb.py schedule, 6-min slot)
#   TA+22m     leg B case S2: X1 = n42-26 3, X2 = n42-26 4, X3 = rs 2 (both n42-26 members + one other)
#   TA+28m     background load stopped; wait for head >= snap-1 head + 100 (cap TA+34m)
#   then       mx-evm-check.py again --against snap 1 (re-org-free), headers 0..H on six RPCs; rs refusal/panic grep
#   TA+35m     every client stops its members; gov5 runs its plain-vs-QMDB scan on member 0's stopped datadir
set -u; D=/data/n42-build/audit-notes/devnet
ROUND=$1; T0=$2; RD=$D/$ROUND; TA=$((T0 + 840)); [ "${MXE_SKIP_C:-0}" = 1 ] && TA=$T0   # MXE_SKIP_C=1: debug, legs A/B only
[ "${MX_LOCKED:-}" = 1 ] || { echo "refusing: run under the round lock (mxevm-arm.sh)"; exit 1; }
. ${MXE_CONF:-$D/mxevm.conf}
log() { echo "$(TZ=America/New_York date +%T) $*"; }
OFF=$MXE_PORT_OFFSET
if [ "$MXE_ALLRS" = 1 ]; then RSM="0 1 2 3 4"; FOL=0; else RSM="1 2"; FOL=$MXE_FOLLOWER; fi
export P1_BIN=$RS_BIN P1_GENESIS_NOW=0 P1_CPUS=192-226,228-255 P1_LOW_SHIFT=0 P1_PORT_OFFSET=$OFF P1_MEMBERS_ALL="$RSM"
TOOL=$D/$ROUND-tool/scripts/profile1-round.sh
PORTS=""; for i in 0 1 2 3 4; do PORTS="$PORTS $((20140 + OFF + i))"; done; PORTS=${PORTS# }
URLS=""; for p in $PORTS; do URLS="$URLS --rpc http://127.0.0.1:$p"; done
[ "$FOL" = 1 ] && URLS="$URLS --rpc http://127.0.0.1:$MXE_FOLLOWER_RPC"
MY=$((20141 + OFF)); STOPF=$D/am35-trigger/$ROUND-stop; S=$RD/STOP
w() { local t=$(($1)); while [ $(date +%s) -lt $t ]; do [ -e $S ] && return 1; sleep 1; done; }
rpc() { curl -s -m 5 -X POST -H 'content-type: application/json' --data "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$2\",\"params\":$3}" http://127.0.0.1:$1; }
hgt() { rpc $1 eth_blockNumber '[]' | python3 -c 'import json,sys
try: print(int(json.load(sys.stdin)["result"],16))
except Exception: print("-")'; }
hall() { for p in $PORTS; do echo -n ":$p=$(hgt $p) "; done; }
minh() { for p in $PORTS; do hgt $p; done | /usr/bin/grep -v -- - | sort -n | head -1; }
busy() { local p b=""; for p in "$@"; do ss -Hltn "sport = :$p" 2>/dev/null | /usr/bin/grep -q . && b="$b $p"; done; echo "${b# }"; }
strip() { sed -E 's/\x1b\[[0-9;]*m//g' "$@"; }
# up_rs <leg dir> <member> <fallback 0|1>
up_rs() { local env=""; [ "$3" = 1 ] && [ "$2" = "$FB_RS_MEMBER" ] && env="$FB_RS"
  P1_DIR=$1 P1_GENESIS=$1/genesis.json P1_MEMBERS=$2 P1_EXTRA_ENV="$env" P1_EXTRA_PEERS="$(tr '\n' ' ' < $1/peers-m$2.txt)" \
    bash $TOOL up 2>&1 | /usr/bin/tail -n 1 | cut -c1-160; [ -n "$env" ] && echo "  (fallback env: $env)"; }
stop_rs() { P1_DIR=$1 P1_MEMBERS="$2" bash $TOOL stop 2>&1 | tr '\n' ' '; }
down_rs() { P1_DIR=$1 P1_MEMBERS="$RSM" bash $TOOL down 2>&1 | /usr/bin/tail -n 1; }
ERR_RE='CommitteeLinkError|is not the parent.s committee evidence|committee-evidence link broken|cannot stamp the committee-evidence root|committee pool in the genesis could not be built|panicked'
REF_RE='refus|profile 1:|profile-1|BAD BLOCK|bad block|conflicting commit|safety halt|SAFETY HALT|invalid block|InvalidBlock'
BEN_RE='batched (commit )?vote refused.*view mismatch|Connection refused|connection refused|failed to dial|Failed to dial|OutgoingConnectionError|eth_getProof refused'
rs_errs() { cat $1/m*/v.log* $1/m*/el.log* 2>/dev/null | strip | /usr/bin/grep -aE "$ERR_RE|$REF_RE" | /usr/bin/grep -avE "$BEN_RE"; }
CUR=$RD/c; LPID=""; HPID=""
end() { log "down ($1)"; [ -n "$HPID" ] && kill $HPID 2>/dev/null; [ -n "$LPID" ] && kill $LPID 2>/dev/null
  down_rs $CUR; log "rs members of $CUR down"; exit ${2:-0}; }
stop_round() { log "ROUND STOPPED: $1"; t=${EPOCHREALTIME/./}; printf '%s %s %s\n' "${t:0:13}" "$RD" "$1" > $STOPF.tmp.$$ && mv -f $STOPF.tmp.$$ $STOPF
  log "trigger $STOPF written: every client stops its members"; end "stopped" 2; }
heights() { while :; do l="$(date +%s)"; for p in $PORTS; do l="$l $(hgt $p)"; done; echo "$l"; sleep 2; done; }

touch $RD/RUN
log "round $ROUND T0 $T0 TA $TA; chain $MXE_CHAIN_ID; allrs $MXE_ALLRS; rs members $RSM; ports $PORTS follower $FOL"
log "rs $RS_BIN ($(cat $RS_BIN/COMMIT)) | gov5 $GOV5_COMMIT $GOV5_BIN | n42-26 $N26_COMMIT $N26_BIN"
log "fallbacks (legs C, A): gov5 0 '$FB_GOV5_0', follower '$FB_GOV5_FOLLOWER', n42-26 4 '$FB_N26_4', rs $FB_RS_MEMBER '${FB_RS:-none}'"
[ $(date +%s) -le $((T0 - 30)) ] || { log "ABORT: lock acquired too late (T0-30 passed): re-cut and re-arm"; exit 1; }

# ================================================================ leg C: the committee-pool ramp
if [ "${MXE_SKIP_C:-0}" != 1 ]; then
w $((T0 - 60)) || exit 0
B=$(busy $(for i in 0 1 2 3 4; do echo $((30700 + OFF + i)) $((31700 + OFF + i)) $((20140 + OFF + i)) $((20340 + OFF + i)) $((20440 + OFF + i)); done))
[ -z "$B" ] || { log "ABORT: ports busy before T0: $B"; exit 1; }
w $((T0 + 10)) || end C
for i in $RSM; do log "C up rs $i: $(up_rs $RD/c $i 1)"; done
echo "# t $PORTS" > $RD/c/heights.tsv; heights >> $RD/c/heights.tsv 2>/dev/null & HPID=$!
RS_ARGS=""; MR=""
if [ "$MXE_ALLRS" = 1 ]; then RSTEPS="240:1 300:0 360:3"; else RSTEPS="240:1"; fi
for x in $RSTEPS; do t=${x%:*}; i=${x#*:}; w $((T0 + t)) || end C
  log "C restart rs $i (SIGTERM, same datadir): $(stop_rs $RD/c $i)"; RT=$(date +%s); log "C up rs $i: $(up_rs $RD/c $i 1)"
  RS_ARGS="$RS_ARGS --restart $i:$RT"; MR="$MR$i:http://127.0.0.1:$((20140 + OFF + i)),"
done
[ "$MXE_ALLRS" = 1 ] || RS_ARGS="$RS_ARGS --restart 0:$((T0 + 300)) --restart 3:$((T0 + 360))"
w $((T0 + 600)) || end C
while [ "$(minh)" -lt 60 ] && [ $(date +%s) -lt $((T0 + 650)) ]; do sleep 2; done
log "C check, heights $(hall)"
python3 -I $D/mxevm-legc-check.py $RD/genesis-c.json $URLS --min-blocks 60 $RS_ARGS --member-rpc "$MR" \
  > $RD/legC-check.out 2>&1; CRC=$?; cat $RD/legC-check.out
CE=$(rs_errs $RD/c); log "C rs committee-link/refusal/panic lines: $(echo -n "$CE" | /usr/bin/grep -c .)"; echo "$CE" | /usr/bin/tail -n 5 | cut -c1-200
log "C: non-rs clients report their committee-link lines (gov5 'committee-evidence link broken', n42-26 the same string and 'cannot stamp the committee-evidence root') and, where logged, the active slot counts"
if [ "$CRC" != 0 ] || [ -n "$CE" ]; then stop_round "leg C failed (check rc $CRC, rs lines $(echo -n "$CE" | /usr/bin/grep -c .))"; fi
log "== leg C: PASS on the rs side"
w $((T0 + 660)) || end C
kill $HPID 2>/dev/null; HPID=""; log "C down: $(down_rs $RD/c)"
fi

# ================================================================ leg A: contracts
CUR=$RD/ab
w $((TA - 60)) || end A
B=$(busy $(for i in $RSM; do echo $((30700 + OFF + i)) $((20140 + OFF + i)) $((20340 + OFF + i)); done))
[ -z "$B" ] || stop_round "ports still busy before TA: $B"
w $((TA + 10)) || end A
for i in $RSM; do log "A up rs $i: $(up_rs $RD/ab $i 1)"; done
echo "# t $PORTS" > $RD/ab/heights.tsv; heights >> $RD/ab/heights.tsv 2>/dev/null & HPID=$!
w $((TA + 60)) || end A
LPID=$(bash $D/mx-load.sh $RD/ab $ROUND $MY $((TA + 28 * 60)) $MXE_BG_RATE $PORTS); log "background load $MXE_BG_RATE tx/s, pids $LPID"
w $((TA + 120)) || end A
log "A: loader through rs 1 (http://127.0.0.1:$MY), heights $(hall)"
timeout 600 python3 -I $D/mx-evm-load.py --rpc http://127.0.0.1:$MY --tag $ROUND --manifest $RD/evm-manifest.json > $RD/evm-load.out 2>&1; ARC=$?
/usr/bin/tail -n 4 $RD/evm-load.out
[ "$ARC" = 0 ] || stop_round "leg A loader rc $ARC: $(/usr/bin/tail -n 1 $RD/evm-load.out)"
sleep 20; log "A check 1 (every RPC), heights $(hall)"
python3 -I $D/mx-evm-check.py $RD/evm-manifest.json $URLS --save $RD/evm-snap1.json > $RD/evm-check1.out 2>&1; KRC=$?
/usr/bin/head -n 30 $RD/evm-check1.out
[ "$KRC" = 0 ] || stop_round "leg A check 1 failed"
log "== leg A: PASS (check 1)"
[ "${MXE_ONLY_A:-0}" = 1 ] && end "MXE_ONLY_A: debug run ends after leg A"

# ================================================================ A -> B: restart every member without fallbacks
w $((TA + 780)) || end B
log "A->B: stop rs $RSM (SIGTERM): $(stop_rs $RD/ab "$RSM")"
w $((TA + 840)) || end B
for i in $RSM; do log "B up rs $i (no fallback): $(up_rs $RD/ab $i 0)"; done

# ================================================================ leg B: scattered views
BASE=$(python3 -c "import json;print(json.load(open('$RD/genesis-ab.json'))['config']['hotstuff']['baseTimeoutMs'])")
BV=0
for c in "S1 960 1 0 3" "S2 1320 3 4 2"; do set -- $c
  w $((TA + $2)) || end B
  P1_DIR=$RD/ab python3 -I $D/mxevm-legb.py $RD/ab $1 $((TA + $2)) $3 $4 $5 --own "$RSM" --ports "$PORTS" --base-ms $BASE --tool $TOOL; r=$?
  log "== leg B $1 rc=$r ($(/usr/bin/tail -n 1 $RD/ab/legs.log | cut -c1-120))"
  [ $r = 3 ] && stop_round "leg B $1 STALL: launch blocker"
  [ $r = 0 ] || BV=1
done

# ================================================================ end: re-org-free check, six RPCs
w $((TA + 28 * 60)) || end B
[ -n "$LPID" ] && kill $LPID 2>/dev/null; LPID=""; log "background load stopped"
H1=$(python3 -c "import json;print(json.load(open('$RD/evm-snap1.json'))['head_at_save'])")
while [ "$(minh)" -lt $((H1 + 100)) ] && [ $(date +%s) -lt $((TA + 34 * 60)) ]; do sleep 5; done
log "re-org-free check: snap 1 at head $H1, now $(hall)"
[ "$(minh)" -ge $((H1 + 100)) ] || log "WARNING: fewer than 100 blocks after snap 1 by TA+34m"
python3 -I $D/mx-evm-check.py $RD/evm-manifest.json $URLS --against $RD/evm-snap1.json > $RD/evm-check2.out 2>&1; K2=$?
/usr/bin/head -n 30 $RD/evm-check2.out
AE=$(rs_errs $RD/ab); log "A/B rs refusal/panic/link lines: $(echo -n "$AE" | /usr/bin/grep -c .)"; echo "$AE" | /usr/bin/tail -n 5 | cut -c1-200
V=PASS; [ "$K2" = 0 ] || V=FAIL; [ -z "$AE" ] || V=FAIL; [ "$BV" = 0 ] || V=FAIL
log "legs: $(/usr/bin/grep -a '== ' $RD/ab/legs.log | cut -c1-100 | tr '\n' '|')"
log "== mxevm rs-side verdict: $V (C pass, A check 1 pass, B $( [ $BV = 0 ] && echo pass || echo FAIL ), check 2 rc $K2, rs lines $(echo -n "$AE" | /usr/bin/grep -c .)); round PASS also needs: 0 refusals/panics on gov5 and n42-26, gov5's plain-vs-QMDB scan with 0 mismatches"
w $((TA + 35 * 60)) || end B
kill $HPID 2>/dev/null; HPID=""
log "down: $(down_rs $RD/ab)"
if pgrep -f "^[${RS_BIN:0:1}]${RS_BIN:1}/(n42 node|examples/h2_validator) --datadir $RD/(c|ab)/m[0-9]/" >/dev/null; then log "members still running: datadirs kept"
else for l in c ab; do for i in $RSM; do rm -rf "$RD/$l/m$i/el" "$RD/$l/m$i/consensus"; done; done; log "rs datadirs deleted (logs, manifest, checks kept)"; fi
log "done"
