#!/bin/bash
# The mxevm round runner (mxevm-plan.md), started by mxevm-arm.sh under the round lock:
#   flock -o .round.lock env MX_LOCKED=1 mxevm-run.sh <round> <T0 epoch>
# Config: mxevm.conf (builds, chain id, layout, fallbacks, allowed N42_* env). Order C, A, B; a failure in C or A, a
# leg B stall, or an N42_* env violation stops the round (trigger file am35-trigger/<round>-stop, which every client
# watches). A failed round keeps every datadir and log (no cleanup); only a PASS deletes the rs datadirs.
# rs members run in the runbook forms (mxevm-rs.sh); after every rs start and restart mxevm-envcheck.sh and
# mxevm-cmdcheck.sh read both processes' /proc/<pid>/environ and cmdline; a violation stops the round.
# Times from T0 (leg C chain, genesis timestamp T0) and TA = T0 + 16m (legs A/B chain, genesis timestamp TA):
#   T0+10s     rs members up on genesis-c (fallback env FB_RS on member FB_RS_MEMBER); others start at T0
#   T0+4m/5m/6m  restart one member per client: rs 1 (SIGTERM + up), gov5 0, n42-26 3
#   T0+12m     leg C check (>= 60 blocks; hash + parentBeaconRoot on six RPCs; leaders; rejoin; link errors)
#   T0+13m     every client stops its leg-C members (SIGTERM)
#   TA+10s     rs members up on genesis-ab (fallback env as leg C); others at TA
#   TA+1m      background plain transfers MXE_BG_RATE tx/s over the five RPCs (mx-load.sh) to TA+30m
#   TA+2m      leg A: the 47-tx set three times from three EOAs (tags <round>-s1..s3), started 5 blocks apart, all
#              through rs member 1's RPC; then up to two more sets until every client proposed a block holding a G1/G2
#              creation; then the deployment size ladder (mx-evm-load.py --ladder, tag <round>-ladder, each tx from
#              its own fresh EOA through the RPCs in turn rs 1, gov5 0, n42-26 3, rs 2, n42-26 4, follower): LC the
#              coordinator's 8 rungs (gov5's PUSH3 n PUSH0 RETURN), LX 4 extra rungs, LT a 1,000,000,000-gas transfer
#              through every RPC (admission answers recorded, never included), LP five 64 KiB creates at 200M
#              pending together, repeated until every client led a block meanwhile (at most 2 per block);
#              then the sender groups (mx-evm-load.py --senders, tag <round>-senders; provisional rulings): LS A funds
#              a fresh B and B spends right after (B lands later); LH two transfers from a sender funded for 1.5x the
#              worst case (never both in a block; the large-value one held); LA B's type-4 with A's authorization and
#              A's transfer together (never one block); L7 five relayed-delegated EOAs each send a transfer: never
#              included while every client leads, then the delegations are cleared; mxevm-votes.py reads the rs votes;
#              then mx-evm-check.py on every RPC (saved: snap 1)
#   TA+13m     every client stops its members (SIGTERM); TA+14m restarts them WITHOUT any fallback env
#   TA+16m     leg B case S1: X1 = rs 1, X2 = gov5 0, X3 = n42-26 3   (mxevm-legb.py: kills at S+0/60/200,
#   TA+23m     leg B case S2: X1 = n42-26 3, X2 = n42-26 4, X3 = rs 2  restarts at S+110 and S+250; J after each)
#   TA+30m     background load stopped; wait for head >= snap-1 head + 100 (cap TA+36m)
#   then       mx-evm-check.py again --against snap 1 (re-org-free), headers 0..H on six RPCs; rs refusal/panic grep
#   TA+37m     every client stops its members; gov5 runs its plain-vs-QMDB scan on member 0's stopped datadir
set -u; D=/data/n42-build/audit-notes/devnet
ROUND=$1; T0=$2; RD=$D/$ROUND; TA=$((T0 + 960)); [ "${MXE_SKIP_C:-0}" = 1 ] && TA=$T0   # MXE_SKIP_C=1: debug, legs A/B only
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
# rs members are launched in the runbook forms by mxevm-rs.sh (env -i, --bls-key-file, --http.api eth,net,web3,txpool);
# profile1-round.sh is used by the arm for `init` only. Every start is followed by the env and cmdline checks.
export MXE_RS_ALL="$RSM"
RSL=$D/mxevm-rs.sh
# up_rs <leg dir> <member> <first start 0|1> <fallback 0|1>: start, checks; a violation stops the round
up_rs() { local out rc; out=$(bash $RSL start $1 $2 $3 $4 2>&1); rc=$?; echo "$out" | sed 's/^/  /' | cut -c1-200
  [ $rc = 0 ] || stop_round "rs member $2 ($1): start failed or env/cmdline check violated (rc $rc)"; }
stop_rs() { bash $RSL stop $1 $2 2>&1 | tr '\n' ' '; }
down_rs() { bash $RSL stop $1 $RSM 2>&1 | tr '\n' ' '; }
ERR_RE='CommitteeLinkError|is not the parent.s committee evidence|committee-evidence link broken|cannot stamp the committee-evidence root|committee pool in the genesis could not be built|panicked'
REF_RE='refus|profile 1:|profile-1|BAD BLOCK|bad block|conflicting commit|safety halt|SAFETY HALT|invalid block|InvalidBlock'
BEN_RE='batched (commit )?vote refused.*view mismatch|Connection refused|connection refused|failed to dial|Failed to dial|OutgoingConnectionError|eth_getProof refused'
rs_errs() { cat $1/m*/v.log* $1/m*/el.log* 2>/dev/null | strip | /usr/bin/grep -aE "$ERR_RE|$REF_RE" | /usr/bin/grep -avE "$BEN_RE"; }
CUR=$RD/c; LPID=""; HPID=""
end() { log "down ($1)"; [ -n "$HPID" ] && kill $HPID 2>/dev/null; [ -n "$LPID" ] && kill $LPID 2>/dev/null
  down_rs $CUR; log "rs members of $CUR down; datadirs and logs kept"; exit ${2:-0}; }
stop_round() { log "ROUND STOPPED: $1"; t=${EPOCHREALTIME/./}; printf '%s %s %s\n' "${t:0:13}" "$RD" "$1" > $STOPF.tmp.$$ && mv -f $STOPF.tmp.$$ $STOPF
  log "trigger $STOPF written: every client stops its members and keeps its datadirs and logs"; end "stopped" 2; }
heights() { while :; do l="$(date +%s)"; for p in $PORTS; do l="$l $(hgt $p)"; done; echo "$l"; sleep 2; done; }

touch $RD/RUN
log "round $ROUND T0 $T0 TA $TA; chain $MXE_CHAIN_ID; allrs $MXE_ALLRS; rs members $RSM; ports $PORTS follower $FOL"
log "rs $RS_BIN ($(cat $RS_BIN/COMMIT)) | gov5 $GOV5_COMMIT $GOV5_BIN | n42-26 $N26_COMMIT $N26_BIN"
log "fallbacks (legs C, A): gov5 0 '$FB_GOV5_0', follower '$FB_GOV5_FOLLOWER', n42-26 4 '$FB_N26_4', rs $FB_RS_MEMBER '${FB_RS:-none}'"
log "allowed N42_* env: gov5 '$ENV_ALLOWED_GOV5' | rs '$ENV_ALLOWED_RS' | n42-26 '$ENV_ALLOWED_N26'"
[ $(date +%s) -le $((T0 - 30)) ] || { log "ABORT: lock acquired too late (T0-30 passed): re-cut and re-arm"; exit 1; }

# ================================================================ leg C: the committee-pool ramp
if [ "${MXE_SKIP_C:-0}" != 1 ]; then
w $((T0 - 60)) || exit 0
B=$(busy $(for i in 0 1 2 3 4; do echo $((30700 + OFF + i)) $((31700 + OFF + i)) $((20140 + OFF + i)) $((20340 + OFF + i)) $((20440 + OFF + i)); done))
[ -z "$B" ] || { log "ABORT: ports busy before T0: $B"; exit 1; }
w $((T0 + 10)) || end C
for i in $RSM; do log "C up rs $i (first start, floor 0, fallback on $FB_RS_MEMBER)"; up_rs $RD/c $i 1 1; done
echo "# t $PORTS" > $RD/c/heights.tsv; heights >> $RD/c/heights.tsv 2>/dev/null & HPID=$!
RS_ARGS=""; MR=""
if [ "$MXE_ALLRS" = 1 ]; then RSTEPS="240:1 300:0 360:3"; else RSTEPS="240:1"; fi
for x in $RSTEPS; do t=${x%:*}; i=${x#*:}; w $((T0 + t)) || end C
  log "C restart rs $i (SIGTERM, same datadir): $(stop_rs $RD/c $i)"; RT=$(date +%s); log "C up rs $i (restart, no floor)"; up_rs $RD/c $i 0 1
  RS_ARGS="$RS_ARGS --restart $i:$RT"; MR="$MR$i:http://127.0.0.1:$((20140 + OFF + i)),"
done
[ "$MXE_ALLRS" = 1 ] || RS_ARGS="$RS_ARGS --restart 0:$((T0 + 300)) --restart 3:$((T0 + 360))"
w $((T0 + 720)) || end C
while [ "$(minh)" -lt 60 ] && [ $(date +%s) -lt $((T0 + 770)) ]; do sleep 2; done
log "C check, heights $(hall)"
python3 -I $D/mxevm-legc-check.py $RD/genesis-c.json $URLS --min-blocks 60 $RS_ARGS --member-rpc "$MR" \
  > $RD/legC-check.out 2>&1; CRC=$?; cat $RD/legC-check.out
CE=$(rs_errs $RD/c); log "C rs committee-link/refusal/panic lines: $(echo -n "$CE" | /usr/bin/grep -c .)"; echo "$CE" | /usr/bin/tail -n 5 | cut -c1-200
log "C: gov5 and n42-26 report their committee-link lines ('committee-evidence link broken'; n42-26 also 'cannot stamp the committee-evidence root') and, where logged, the active slot counts"
if [ "$CRC" != 0 ] || [ -n "$CE" ]; then stop_round "leg C failed (check rc $CRC, rs lines $(echo -n "$CE" | /usr/bin/grep -c .))"; fi
log "== leg C: PASS on the rs side"
w $((T0 + 780)) || end C
kill $HPID 2>/dev/null; HPID=""; log "C down: $(down_rs $RD/c)"
fi

# ================================================================ leg A: contracts
CUR=$RD/ab
w $((TA - 60)) || end A
B=$(busy $(for i in $RSM; do echo $((30700 + OFF + i)) $((20140 + OFF + i)) $((20340 + OFF + i)); done))
[ -z "$B" ] || stop_round "ports still busy before TA: $B"
w $((TA + 10)) || end A
for i in $RSM; do log "A up rs $i (first start, floor 0, fallback on $FB_RS_MEMBER)"; up_rs $RD/ab $i 1 1; done
echo "# t $PORTS" > $RD/ab/heights.tsv; heights >> $RD/ab/heights.tsv 2>/dev/null & HPID=$!
w $((TA + 60)) || end A
LPID=$(bash $D/mx-load.sh $RD/ab $ROUND $MY $((TA + 30 * 60)) $MXE_BG_RATE $PORTS); log "background load $MXE_BG_RATE tx/s, pids $LPID"
w $((TA + 120)) || end A
loader() { timeout 600 python3 -I $D/mx-evm-load.py --rpc http://127.0.0.1:$MY --tag $ROUND-s$1 --manifest $RD/evm-manifest-s$1.json > $RD/evm-load-s$1.out 2>&1; }
MANS=""; PIDS=""
for k in 1 2 3; do
  if [ $k -gt 1 ]; then h0=$(hgt $MY); while [ "$(hgt $MY)" != - ] && [ "$(hgt $MY)" -lt $((h0 + 5)) ]; do [ -e $S ] && end A; sleep 1; done; fi
  log "A: set $k (EOA tag $ROUND-s$k) through rs 1 (http://127.0.0.1:$MY), heights $(hall)"
  loader $k & PIDS="$PIDS $!"; MANS="$MANS $RD/evm-manifest-s$k.json"
done
ARC=0; for p in $PIDS; do wait $p || ARC=1; done
for k in 1 2 3; do log "A set $k: $(/usr/bin/tail -n 1 $RD/evm-load-s$k.out)"; done
[ "$ARC" = 0 ] || stop_round "leg A: a loader set failed"
GCL="--genesis $RD/genesis-ab.json --client 0:gov5,1:rs,2:rs,3:n42-26,4:n42-26"
for k in 4 5; do
  python3 -I $D/mx-evm-check.py $MANS --rpc http://127.0.0.1:$MY $GCL --coverage-only > $RD/evm-coverage.out 2>&1 && break
  log "A: $(/usr/bin/grep -a 'creation blocks' $RD/evm-coverage.out | /usr/bin/tail -n 1 | cut -c1-200); sending set $k"
  loader $k || stop_round "leg A: set $k failed: $(/usr/bin/tail -n 1 $RD/evm-load-s$k.out)"; MANS="$MANS $RD/evm-manifest-s$k.json"
done
log "A: $(python3 -I $D/mx-evm-check.py $MANS --rpc http://127.0.0.1:$MY $GCL --coverage-only 2>&1 | /usr/bin/grep -a 'creation blocks' | cut -c1-240)"
SENDS=""; for i in 1 0 3 2 4; do SENDS="$SENDS --send-rpc http://127.0.0.1:$((20140 + OFF + i))"; done
[ "$FOL" = 1 ] && SENDS="$SENDS --send-rpc http://127.0.0.1:$MXE_FOLLOWER_RPC"
LT0=$(date -u +%FT%TZ); log "A: deployment size ladder + packing + never-includable (EOA tag $ROUND-ladder) through rs 1, gov5 0, n42-26 3, ... in turn, heights $(hall)"
timeout 600 python3 -I $D/mx-evm-load.py --ladder --rpc http://127.0.0.1:$MY $SENDS $GCL --pack-reps ${MXE_PACK_REPS:-3} \
  --tag $ROUND-ladder --manifest $RD/evm-manifest-ladder.json > $RD/evm-load-ladder.out 2>&1 \
  || stop_round "leg A: the deployment size ladder failed: $(/usr/bin/tail -n 1 $RD/evm-load-ladder.out)"
LT1=$(date -u +%FT%TZ)
log "A ladder: $(/usr/bin/tail -n 1 $RD/evm-load-ladder.out | cut -c1-200)"
/usr/bin/grep -a 'pack \|FINDING' $RD/evm-load-ladder.out | cut -c1-220
PW=$(python3 -c "import json;m=json.load(open('$RD/evm-manifest-ladder.json'));print(' '.join('%d..%d' % (g['head_at_submit'], g['last_block']) for g in m['pack']))")
log "A packing window: $LT0 .. $LT1 UTC, blocks $PW (handoff: gov5 and n42-26 grep their logs for refused proposals in this window)"
PE=$(rs_errs $RD/ab); log "A rs refusal/panic lines so far (packing window included): $(echo -n "$PE" | /usr/bin/grep -c .)"
MANS="$MANS $RD/evm-manifest-ladder.json"
ST0=$(date -u +%FT%TZ); log "A: sender groups L7 (EIP-7702 senders), LS (fund-spend), LH (1.5x worst case) (EOA tag $ROUND-senders) through the RPCs in turn, heights $(hall)"
timeout 900 python3 -I $D/mx-evm-load.py --senders --rpc http://127.0.0.1:$MY $SENDS $GCL --ls-reps ${MXE_LS_REPS:-2} --auth-reps ${MXE_AUTH_REPS:-2} \
  --held-blocks ${MXE_HELD_BLOCKS:-4} --l7-wait-blocks ${MXE_L7_WAIT:-5} \
  --tag $ROUND-senders --manifest $RD/evm-manifest-senders.json > $RD/evm-load-senders.out 2>&1; SRC=$?
ST1=$(date -u +%FT%TZ)
log "A senders: $(/usr/bin/tail -n 1 $RD/evm-load-senders.out | cut -c1-200)"
/usr/bin/grep -a '  ok  L\|  BAD ' $RD/evm-load-senders.out | /usr/bin/grep -av ' status [01] (designed' | cut -c1-220
SW=$(python3 -c "import json;m=json.load(open('$RD/evm-manifest-senders.json'));s=m['senders'];w=[x['block'] for x in s['l7_window']];print('L7 pending window', min(w), '..', max(w), 'LA', [(e['block_b'], e['block_a']) for e in s['la']], 'LS', [(e['block_a'], e['block_b']) for e in s['ls']], 'LH', [(e['kind'], e.get('block_1'), e.get('block_2', 'held')) for e in s['lh']])" 2>&1)
log "A sender window: $ST0 .. $ST1 UTC, $SW (handoff: gov5 and n42-26 grep their logs for refused proposals and withheld or missed votes on these blocks)"
python3 -I $D/mxevm-votes.py $RD/evm-manifest-senders.json $RD/ab --rs "$(echo $RSM | tr ' ' ',')" > $RD/evm-votes.out 2>&1; VRC=$?
/usr/bin/grep -a '^mxevm-votes' $RD/evm-votes.out; /usr/bin/grep -a '^  ' $RD/evm-votes.out | head -20 | cut -c1-220
/usr/bin/grep -a ' L7: \| LA ' $RD/evm-load-senders.out | cut -c1-400
[ "$SRC" = 0 ] || stop_round "leg A: the sender groups failed: $(/usr/bin/tail -n 1 $RD/evm-load-senders.out | cut -c1-200)"
[ "$VRC" = 0 ] || stop_round "leg A: an rs member missed a vote on a block led while 7702 senders' transfers were pending"
MANS="$MANS $RD/evm-manifest-senders.json"
[ "$MXE_ALLRS" = 1 ] && log "A: all-rs dry run: client labels are the mixed layout's slots (0 gov5, 1-2 rs, 3-4 n42-26); every member is rs"
sleep 20; log "A check 1 (every RPC), heights $(hall)"
python3 -I $D/mx-evm-check.py $MANS $URLS $GCL --save $RD/evm-snap1.json > $RD/evm-check1.out 2>&1; KRC=$?
/usr/bin/grep -a '^mx-evm-check' $RD/evm-check1.out; /usr/bin/grep -a '^  [a-z]' $RD/evm-check1.out | /usr/bin/grep -av '^  tx ' | head -40
[ "$KRC" = 0 ] || stop_round "leg A check 1 failed"
log "== leg A: PASS (check 1, $(echo $MANS | wc -w) sets)"
[ "${MXE_ONLY_A:-0}" = 1 ] && end "MXE_ONLY_A: debug run ends after leg A"

# ================================================================ A -> B: restart every member without fallbacks
w $((TA + 780)) || end B
log "A->B: stop rs $RSM (SIGTERM): $(stop_rs $RD/ab "$RSM")"
w $((TA + 840)) || end B
for i in $RSM; do log "B up rs $i (restart, no floor, no fallback)"; up_rs $RD/ab $i 0 0; done

# ================================================================ leg B: scattered views
BASE=$(python3 -c "import json;print(json.load(open('$RD/genesis-ab.json'))['config']['hotstuff']['baseTimeoutMs'])")
BV=0
for c in "S1 960 1 0 3" "S2 1380 3 4 2"; do set -- $c
  w $((TA + $2)) || end B
  P1_DIR=$RD/ab python3 -I $D/mxevm-legb.py $RD/ab $1 $((TA + $2)) $3 $4 $5 --own "$RSM" --ports "$PORTS" --base-ms $BASE --tool $TOOL; r=$?
  log "== leg B $1 rc=$r ($(/usr/bin/tail -n 1 $RD/ab/legs.log | cut -c1-120))"
  [ $r = 3 ] && stop_round "leg B $1 STALL: launch blocker"
  [ $r = 5 ] && stop_round "leg B $1: N42_* env check failed on a restarted rs member"
  [ $r = 0 ] || BV=1
done

# ================================================================ end: re-org-free check, six RPCs
w $((TA + 30 * 60)) || end B
[ -n "$LPID" ] && kill $LPID 2>/dev/null; LPID=""; log "background load stopped"
H1=$(python3 -c "import json;print(json.load(open('$RD/evm-snap1.json'))['head_at_save'])")
while [ "$(minh)" -lt $((H1 + 100)) ] && [ $(date +%s) -lt $((TA + 36 * 60)) ]; do sleep 5; done
log "re-org-free check: snap 1 at head $H1, now $(hall)"
RG=0; [ "$(minh)" -ge $((H1 + 100)) ] || { log "re-org-free check: fewer than 100 blocks after snap 1 by TA+36m: FAIL"; RG=1; }
python3 -I $D/mx-evm-check.py $MANS $URLS $GCL --against $RD/evm-snap1.json > $RD/evm-check2.out 2>&1; K2=$?
/usr/bin/grep -a '^mx-evm-check' $RD/evm-check2.out; /usr/bin/grep -a '^  [a-z]' $RD/evm-check2.out | /usr/bin/grep -av '^  tx ' | head -40
AE=$(rs_errs $RD/ab); log "A/B rs refusal/panic/link lines: $(echo -n "$AE" | /usr/bin/grep -c .)"; echo "$AE" | /usr/bin/tail -n 5 | cut -c1-200
V=PASS; [ "$K2" = 0 ] || V=FAIL; [ -z "$AE" ] || V=FAIL; [ "$BV" = 0 ] || V=FAIL; [ "$RG" = 0 ] || V=FAIL
log "legs: $(/usr/bin/grep -a '== ' $RD/ab/legs.log | cut -c1-100 | tr '\n' '|')"
log "== mxevm rs-side verdict: $V (C pass, A check 1 pass, B $( [ $BV = 0 ] && echo pass || echo FAIL ), check 2 rc $K2, re-org gap ok $([ $RG = 0 ] && echo yes || echo no), rs lines $(echo -n "$AE" | /usr/bin/grep -c .)); round PASS also needs: 0 refusals/panics and clean env checks on gov5 and n42-26, gov5's plain-vs-QMDB scan with 0 mismatches"
w $((TA + 37 * 60)) || end B
kill $HPID 2>/dev/null; HPID=""
log "down: $(down_rs $RD/ab)"
if [ "$V" != PASS ]; then log "rs side not PASS: every datadir and log kept for analysis"
elif pgrep -f "/(n42 node|examples/h2_validator) --datadir $RD/(c|ab)/m[0-9]/" >/dev/null; then log "members still running: datadirs kept"
else for l in c ab; do for i in $RSM; do rm -rf -- "${RD:?}/${l:?}/m${i:?}/el" "${RD:?}/${l:?}/m${i:?}/consensus"; done; done; log "PASS: rs datadirs deleted (logs, manifests, checks kept)"; fi
log "done"
