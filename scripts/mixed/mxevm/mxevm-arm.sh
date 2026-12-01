#!/bin/bash
# Arm the mxevm round (mxevm-plan.md).   Usage: mxevm-arm.sh <round> <T0 epoch>
# Config: mxevm.conf (builds, chain id, layout, fallbacks; every value overridable from the environment).
# 1. refuses unless the three builds match their sha256 (rs: SHA256SUMS + COMMIT), MemAvailable >= 40 GB, /data >= 60 GB,
#    T0 is >= MXE_MIN_LEAD s away (default 720: the 12-minute lead rule), the round name is unused;
# 2. cuts two AM39 geneses (mx-genesis.py: five test validators, e9i's config, the 8282 predeploys; + 2,800 funded
#    test accounts sha256("mxevm-alloc-account-<i>")[0:20], balance only; chainId MXE_CHAIN_ID; extraData = the AM39
#    configDigest, then --check):
#      genesis-<round>-c.json   leg C, timestamp T0,           committeePool.rampBlocks = MXE_RAMP_C (10)
#      genesis-<round>-ab.json  legs A and B, timestamp TA = T0 + 840 (T0+14m), rampBlocks as e9i (1,000,000)
# 3. the tool copy of profile1-round.sh (mxv131's, plus P1_EXTRA_ENV exported after the N42_* clean-out: the
#    per-member fallback env), rs members initialised in <round>/c and <round>/ab, peers-m<i>.txt (the other
#    clients' members, direct: no proxy in this round);
# 4. starts mxevm-run.sh under flock -o on the round lock (NOARM=1: steps 1-3 only).
set -eu; D=/data/n42-build/audit-notes/devnet; R=${1:?round}; T0=${2:?T0}
. ${MXE_CONF:-$D/mxevm.conf}
want() { [ "$(sha256sum "$1" | cut -c1-64)" = "$2" ] || { echo "REFUSED: $1 sha256 is not $2"; exit 1; }; }
[ "$(cat $RS_BIN/COMMIT)" = "$RS_COMMIT" ] || { echo "REFUSED: $RS_BIN/COMMIT is not $RS_COMMIT"; exit 1; }
for b in n42 examples/h2_validator examples/h2_keygen; do
  want $RS_BIN/$b $(awk -v b=$b '$2 == b || $2 == "./"b || $2 ~ "/"b"$" {print $1; exit}' $RS_BIN/SHA256SUMS); done
if [ "$MXE_ALLRS" != 1 ]; then want $GOV5_BIN $GOV5_SHA256; want $N26_BIN $N26_SHA256; fi
A=$(awk '/MemAvailable/{print int($2/1048576)}' /proc/meminfo); [ "$A" -ge 40 ] || { echo "REFUSED: MemAvailable $A GB < 40"; exit 1; }
FREE=$(df --output=avail -BG /data | /usr/bin/tail -n 1 | tr -dc 0-9); [ "$FREE" -ge 60 ] || { echo "REFUSED: /data ${FREE} GB free"; exit 1; }
[ $T0 -gt $(( $(date +%s) + ${MXE_MIN_LEAD:-720} )) ] || { echo "REFUSED: T0 closer than ${MXE_MIN_LEAD:-720} s"; exit 1; }
RD=$D/$R; [ ! -e $RD/RUN ] || { echo "REFUSED: $RD has run: pick a new round name"; exit 1; }
[ "$MXE_CHAIN_ID" != 1144 ] || { echo "REFUSED: chain id 1144 is the testnet's"; exit 1; }
GD=/data/blockchain/wr-logs/qs-scratch/profile1/gate6; DIG=/data/n42-build/wt-mxevm/scripts/p1-config-digest.py
[ -f $DIG ] || DIG=/data/n42-build/wt-docs/scripts/p1-config-digest.py
TA=$((T0 + 840)); [ "${MXE_SKIP_C:-0}" = 1 ] && TA=$T0
cut() { # cut <out> <timestamp> <ramp or ->
  local G=$1; [ ! -e $G ] || { echo "REFUSED: $G exists"; exit 1; }
  python3 $D/mx-genesis.py $G.tmp $2 > /dev/null
  python3 -I - $G.tmp $MXE_CHAIN_ID $3 <<'PY'
import hashlib, json, sys
p, cid, ramp = sys.argv[1], int(sys.argv[2]), sys.argv[3]
g = json.load(open(p)); g["config"]["chainId"] = cid
assert cid != 1144
if ramp != "-":
    cp = g["config"]["hotstuff"]["committeePool"]; cp["rampBlocks"] = int(ramp)
    assert cp["poolSize"] == 200000 and cp["committeeSize"] == 512, cp
for i in range(2800):
    a = "0x" + hashlib.sha256(f"mxevm-alloc-account-{i}".encode()).hexdigest()[:40]
    assert a not in g["alloc"]; g["alloc"][a] = {"balance": hex(10**18 + i)}
json.dump(g, open(p, "w"), indent=2)
PY
  local D0; D0=$(python3 -I $DIG $G.tmp | awk '{print $NF}')
  python3 -c "import json,sys;g=json.load(open(sys.argv[1]));g['extraData']=sys.argv[2];json.dump(g,open(sys.argv[3],'w'),indent=2)" $G.tmp $D0 $G
  rm -f $G.tmp; python3 -I $DIG $G --check
  echo "genesis $G: chainId $MXE_CHAIN_ID ramp $(python3 -c "import json;print(json.load(open('$G'))['config']['hotstuff']['committeePool']['rampBlocks'])") timestamp $2 sha256 $(sha256sum $G | cut -c1-64)"
}
GC=$GD/genesis-$R-c.json; GAB=$GD/genesis-$R-ab.json
cut $GC $T0 $MXE_RAMP_C; cut $GAB $TA -

# ---- tool copy of profile1-round.sh (mxv131's, plus the per-member fallback env)
TOOL=$D/$R-tool; mkdir -p $TOOL/scripts
python3 - $D/mxv131-tool/scripts/profile1-round.sh $TOOL/scripts/profile1-round.sh <<'PY'
import sys
s = open(sys.argv[1]).read()
anchor = "for v in $(compgen -e | /usr/bin/grep '^N42_'); do unset \"$v\"; done\n"
assert s.count(anchor) == 1
add = "# mxevm: a forced CPU fallback for this member (NAME=value ...), legs C and A only.\nfor kv in ${P1_EXTRA_ENV:-}; do export \"$kv\"; done\n"
open(sys.argv[2], "w").write(s.replace(anchor, anchor + add))
PY
bash -n $TOOL/scripts/profile1-round.sh

# ---- rs members and peers, both chains
if [ "$MXE_ALLRS" = 1 ]; then RSM="0 1 2 3 4"; else RSM="1 2"; fi
OFF=$MXE_PORT_OFFSET
for leg in c ab; do
  G=$GC; [ $leg = ab ] && G=$GAB
  mkdir -p $RD/$leg
  ( cd $TOOL; export P1_DIR=$RD/$leg P1_BIN=$RS_BIN P1_GENESIS=$G P1_GENESIS_NOW=0 P1_CPUS=192-226,228-255 P1_LOW_SHIFT=0 \
      P1_PORT_OFFSET=$OFF P1_MEMBERS="$RSM"; bash scripts/profile1-round.sh init 2>&1 | /usr/bin/grep -aE "member|hash=" | sed "s/^/$leg: /" )
  for i in $RSM; do : > $RD/$leg/peers-m$i.txt; done
  if [ "$MXE_ALLRS" != 1 ]; then
    for i in $RSM; do for j in 0 3 4; do eval id=\$MXE_PEER_$j
      echo "/ip4/127.0.0.1/tcp/$((30700 + OFF + j))/p2p/$id" >> $RD/$leg/peers-m$i.txt; done; done
  fi
done
cp $GC $RD/genesis-c.json; cp $GAB $RD/genesis-ab.json
{ echo "# mxevm $R: peer multiaddrs (direct, no proxy); chain id $MXE_CHAIN_ID; T0 $T0 ($(TZ=America/New_York date -d @$T0 '+%F %T') EST), TA $TA"
  for j in 0 1 2 3 4; do
    if [ -f $RD/c/m$j/peer-id ]; then id=$(cat $RD/c/m$j/peer-id); else eval id=\$MXE_PEER_$j; fi
    echo "member $j /ip4/127.0.0.1/tcp/$((30700 + OFF + j))/p2p/$id rpc 127.0.0.1:$((20140 + OFF + j))"; done
  echo "genesis-c  $GC sha256 $(sha256sum $GC | cut -c1-64) hash(rs n42 init) $(sed -E 's/\x1b\[[0-9;]*m//g' $RD/c/m$(echo $RSM | awk '{print $1}')/init.log | /usr/bin/grep -aoE 'hash=0x[0-9a-f]{64}' | /usr/bin/tail -n 1)"
  echo "genesis-ab $GAB sha256 $(sha256sum $GAB | cut -c1-64) hash(rs n42 init) $(sed -E 's/\x1b\[[0-9;]*m//g' $RD/ab/m$(echo $RSM | awk '{print $1}')/init.log | /usr/bin/grep -aoE 'hash=0x[0-9a-f]{64}' | /usr/bin/tail -n 1)"
} | tee $RD/handoff-peers.txt
[ -n "${NOARM:-}" ] && { echo "NOARM: cut and init only"; exit 0; }
(setsid taskset -c 192-226,228-255 flock -o $D/.round.lock env MX_LOCKED=1 MXE_SKIP_C=${MXE_SKIP_C:-0} MXE_ONLY_A=${MXE_ONLY_A:-0} MXE_CONF=${MXE_CONF:-$D/mxevm.conf} bash $D/mxevm-run.sh $R $T0 > $D/$R.out 2>&1 < /dev/null &)
echo "armed $R T0 $T0 (TA $TA); output $D/$R.out"
