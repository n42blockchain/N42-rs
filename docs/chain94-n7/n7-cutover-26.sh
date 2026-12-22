#!/usr/bin/env bash
# n42-26 production launcher for the 7-validator chain-94 cutover (members m5, m6; pin 675a9448 = 104df49c + the AM48 1.5a vote guards).
# Derived from the mxrp rehearsal launcher (mxrp-26.sh). Operators set every value below; nothing is defaulted
# that differs between hosts.
# Required env: M (5|6) DIR (member root; datadir = $DIR/node) G (genesis path) KEY (BLS key path, 0600)
#   PEERS_FILE (comma list of the other members' multiaddrs) BIN BSHA INIT ISHA IP (consensus listen IP)
#   P_CONS P_EL P_HTTP P_AUTH P_HUB (ports) MAX_SIGNED_VIEW (published by the coordinator)
# First start only: BUNDLE (CP1 bundle dir) FLOOR (mandatory). Restart: neither (the journal carries the floor).
# Verbs: (none) start or restart;  dry = every refusal check, creates nothing, starts nothing (`dry refloor`
#   checks a refloor);  refloor = start an existing datadir with a new higher FLOOR (after an abort);
#   p2pid = create the p2p key once and print the peer id (before the cutover).
# Usage: M=5|6 G=<genesis> KEY=<BLS test key of M> PEERS_FILE=<comma list of the other members' multiaddrs>
#        BIN BSHA INIT ISHA [BUNDLE=<dir> on the first start] [FLOOR=<view> on the first start] mx7-26.sh [dry]
# First start: the datadir must not exist; it is initialised from BUNDLE with the n42-init-snapshot binary.
# Restart (datadir exists): no BUNDLE, no FLOOR; the journal is reused.
# Triggers in $DIR: restart (SIGTERM, 10 s, start again; peers re-read), stop (SIGTERM, exit); $DV/mx7/STOP stops all.
set -uo pipefail
M=${M:?M unset}; case $M in 5|6) ;; *) echo "M must be 5 or 6"; exit 1;; esac; CPUS=${CPUS:-}
# Verb `p2pid` (needs only M and DIR): creates $DIR/keys/p2p.hex once (32 random bytes as hex, 0600; the libp2p
# Ed25519 seed) and prints the member's peer id. Run it BEFORE the cutover: the other members' peer lists need the id.
# It never overwrites an existing key, and prints nothing of the key.
if [ "${1:-}" = p2pid ]; then
  D=${DIR:?DIR unset}/keys; mkdir -p "$D"; chmod 700 "$D"
  [ -e "$D/p2p.hex" ] || ( umask 077; openssl rand -hex 32 > "$D/p2p.hex" )
  [ "$(stat -c '%a' "$D/p2p.hex")" = 600 ] || { echo "REFUSE: $D/p2p.hex is not 0600"; exit 1; }
  grep -qE '^[0-9a-fA-F]{64}[[:space:]]*$' "$D/p2p.hex" || { echo "REFUSE: $D/p2p.hex is not 64 hex digits"; exit 1; }
  # PKCS#8 wrapper of the seed -> raw public key -> libp2p peer id (identity multihash of the protobuf key).
  PUB=$( { printf '302e020100300506032b657004220420'; tr -d ' \n\r' < "$D/p2p.hex"; } | xxd -r -p \
        | openssl pkey -inform DER -pubout -outform DER 2>/dev/null | tail -c 32 | xxd -p -c 64 )
  [ ${#PUB} = 64 ] || { echo "REFUSE: could not derive the public key (openssl with Ed25519 needed)"; exit 1; }
  python3 -I -c "import sys
b=bytes.fromhex('002408011220'+sys.argv[1]); n=int.from_bytes(b,'big'); a='123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'; o=''
while n: n,r=divmod(n,58); o=a[r]+o
print('peer id m'+sys.argv[2]+': '+'1'*(len(b)-len(b.lstrip(b'\\0')))+o)" "$PUB" "$M"
  exit 0
fi
G=${G:?G unset}; KEY=${KEY:?KEY unset}; PEERS_FILE=${PEERS_FILE:?PEERS_FILE unset}
BIN=${BIN:?BIN unset}; BSHA=${BSHA:?BSHA unset}; INIT=${INIT:?INIT unset}; ISHA=${ISHA:?ISHA unset}; IP=${IP:?IP unset}
DIR=${DIR:?DIR unset}; H=$DIR/node
MSV=${MAX_SIGNED_VIEW:?MAX_SIGNED_VIEW unset}; LIVE_MIN=14742944
# Test chains only: N7_TEST_FLOOR_MIN replaces the live minimum. Refused when the key or the genesis is a live
# file (anything under ~/.n42-secrets), so it can never lower the floor on chain 94.
if [ -n "${N7_TEST_FLOOR_MIN:-}" ]; then
  case "$(readlink -f "${KEY:-}") $(readlink -f "${G:-}")" in *"$HOME/.n42-secrets"*) echo "REFUSE: N7_TEST_FLOOR_MIN with a live key or genesis"; exit 1;; esac
  # Second guard, for a live genesis kept under another path: chain id 94 is the live chain.
  CID=$(python3 -I -c "import json,sys;print(json.load(open(sys.argv[1]))['config']['chainId'])" "$G" 2>/dev/null) || CID=unreadable
  [ "$CID" != 94 ] || { echo "REFUSE: N7_TEST_FLOOR_MIN on chain 94"; exit 1; }
  LIVE_MIN=$N7_TEST_FLOOR_MIN
fi
MINFLOOR=$(( MSV + 1 > LIVE_MIN ? MSV + 1 : LIVE_MIN ))
P_CONS=${P_CONS:?}; P_EL=${P_EL:?}; P_HTTP=${P_HTTP:?}; P_AUTH=${P_AUTH:?}; P_HUB=${P_HUB:?}
mkdir -p $DIR; LOG=$DIR/run.log; SAMPLES=$DIR/samples.tsv
log() { echo "$(date +%T.%3N) m$M $*" | tee -a $LOG; }
signed() { [ -e $H/consensus/vote_log.bin ] || { echo "no vote_log yet (nothing signed)"; return; }
  python3 -I -c "import struct,sys;v=struct.unpack('<4Q',open(sys.argv[1],'rb').read(32));print('vote=%d commitvote=%d timeout=%d floor=%d highest=%d'%(*v,max(v[:3])))" $H/consensus/vote_log.bin 2>&1; }
stopreq() { [ -e $DIR/stop ]; }
DRY=${1:-}
[ -z "${N7_TEST_FLOOR_MIN:-}" ] || log "WARNING: N7_TEST_FLOOR_MIN=$N7_TEST_FLOOR_MIN replaces the live minimum 14742944 - TEST CHAINS ONLY (genesis chainId $CID)"
# The floor gate is the first refusal: a wrong floor is never masked by another message.
[ -z "${FLOOR:-}" ] || { [ "$FLOOR" -ge "$MINFLOOR" ] 2>/dev/null || { log "REFUSE: FLOOR '$FLOOR' below the n7 minimum $MINFLOOR"; exit 1; }; }
[ -n "${FLOOR:-}" ] || [ -e $H ] || { log "REFUSE: FLOOR '' below the n7 minimum $MINFLOOR (a first start needs FLOOR)"; exit 1; }
case "$DRY" in ""|dry|refloor) ;; *) echo "unknown verb '$DRY' (none, dry, refloor, p2pid)"; exit 1;; esac
[ "$(sha256sum $BIN | cut -d' ' -f1)" = $BSHA ] || { log "REFUSE: node binary sha256"; exit 1; }
[ "$(sha256sum $INIT | cut -d' ' -f1)" = $ISHA ] || { log "REFUSE: init binary sha256"; exit 1; }
[ -r $G ] || { log "REFUSE: genesis not readable"; exit 1; }
[ -f "$KEY" ] || { log "REFUSE: key file $KEY missing"; exit 1; }
[ "$(stat -c '%a %U' $KEY)" = "600 $(id -un)" ] || { log "REFUSE: key file mode/owner"; exit 1; }
# One key, one process: refuse if any running process already has this key in its environment.
# The node wants bare hex (64 hex digits, no 0x prefix). Checked here so the refusal comes before any datadir exists.
grep -qE '^[0-9a-fA-F]{64}[[:space:]]*$' "$KEY" || { log "REFUSE: key file is not 64 bare hex digits (no 0x prefix)"; exit 1; }
# One key, one process: compare key CONTENT (0x prefix and case ignored) with every running node's key file, so a
# copy of the key under another path is caught too. Nothing of the key is printed.
keyid() { tr -d ' \n\r' < "$1" | sed 's/^0[xX]//' | tr 'A-F' 'a-f' | sha256sum | cut -d' ' -f1; }
MYID=$(keyid "$KEY")
for p in $(pgrep -u $(id -un) -f 'n42-node|n42-h2|geth|n42 ' 2>/dev/null); do
  o=$(tr '\0' '\n' < /proc/$p/environ 2>/dev/null | sed -n 's/^N42_VALIDATOR_KEY=@//p')
  [ -n "$o" ] && [ -r "$o" ] && [ "$(keyid "$o")" = "$MYID" ] && { log "REFUSE: key already used by pid $p"; exit 1; }
done
peers() { tr -d ' \n' < $PEERS_FILE; }
[ -n "$(peers)" ] || { log "REFUSE: empty peer list"; exit 1; }
FIRST=0
if [ "$DRY" = refloor ] || [ "${2:-}" = refloor ]; then
  # Verb `refloor`: start an EXISTING datadir with a new, higher floor (after an aborted cutover the datadir is
  # already there and the plain start refuses FLOOR). The floor only rises: it must be >= the n7 minimum, >= the
  # journal's floor and above every view this datadir signed in (vote, commit vote or Timeout). The node itself also takes max(journal, FLOOR).
  [ -e $H/consensus/cp1-anchor.json ] || { log "REFUSE: refloor needs an initialised datadir ($H has no cp1-anchor.json); remove it and use the first start"; exit 1; }
  [ -z "${BUNDLE:-}" ] || { log "REFUSE: refloor takes no BUNDLE"; exit 1; }
  [ -n "${FLOOR:-}" ] && [ "$FLOOR" -ge "$MINFLOOR" ] || { log "REFUSE: FLOOR '${FLOOR:-}' below the n7 minimum $MINFLOOR"; exit 1; }
  # No vote record yet (the abort came after the init and before the first start): nothing was signed, record = 0.
  if [ -e $H/consensus/vote_log.bin ]; then
    REC=$(python3 -I -c "import struct,sys;v=struct.unpack('<4Q',open(sys.argv[1],'rb').read(32));f=0 if v[3]==2**64-1 else v[3];print(max(v[0]+1,v[1]+1,v[2]+1,f))" $H/consensus/vote_log.bin) \
      || { log "REFUSE: vote record unreadable"; exit 1; }
  else REC=0; fi
  [ "$FLOOR" -ge "$REC" ] || { log "REFUSE: FLOOR $FLOOR is below this datadir's vote record (needs >= $REC); the floor never goes down"; exit 1; }
  [ -e $H/consensus/epoch_schedule.json ] && { log "REFUSE: epoch_schedule.json in $H"; exit 1; }
  log "refloor: FLOOR $FLOOR >= record $REC and >= minimum $MINFLOOR; before: $(signed)"
elif [ -e $H ]; then
  [ -z "${FLOOR:-}" ] && [ -z "${BUNDLE:-}" ] || { log "REFUSE: datadir exists; FLOOR/BUNDLE are for the first start only (to raise the floor of an existing datadir use the refloor verb)"; exit 1; }
  # A datadir that was initialised but never started has no vote record and so no floor: a plain start would run
  # without the operator floor. Refuse; the operator gives the floor through refloor.
  [ -e $H/consensus/vote_log.bin ] || { log "REFUSE: datadir exists without a vote record (init done, never started); start it with the refloor verb and FLOOR"; exit 1; }
  [ -e $H/consensus/epoch_schedule.json ] && { log "REFUSE: epoch_schedule.json in $H"; exit 1; }
else
  # Mandatory floor: above every VIEW any copy of this key ever signed (MAX_SIGNED_VIEW) and >= F_live.
  [ -n "${FLOOR:-}" ] && [ "$FLOOR" -ge "$MINFLOOR" ] || { log "REFUSE: FLOOR '${FLOOR:-}' below the n7 minimum $MINFLOOR"; exit 1; }
  # In preparation there is no bundle yet: `dry` without BUNDLE skips this gate and says so. A real start needs it.
  if [ "$DRY" = dry ] && [ -z "${BUNDLE:-}" ]; then log "BUNDLE gate SKIPPED (no bundle yet)"
  else [ -d "${BUNDLE:-}" ] || { log "REFUSE: first start needs BUNDLE"; exit 1; }; fi
  FIRST=1
fi
for p in $P_CONS $P_EL $P_HTTP $P_AUTH $P_HUB; do ss -ltnu | grep -q ":$p\b" && { log "REFUSE: port $p held"; exit 1; }; done
[ -e $DIR/keys/p2p.hex ] && [ "$(stat -c '%a' $DIR/keys/p2p.hex)" = 600 ] || { log "REFUSE: p2p key $DIR/keys/p2p.hex missing or not 0600"; exit 1; }
log "checks ok; minfloor $MINFLOOR; first $FIRST; ip $IP ports $P_CONS/$P_EL/$P_HTTP/$P_AUTH/$P_HUB; cpus $CPUS; peers $(peers)"
mkenv() {
  ENVS=(PATH=$PATH HOME=$HOME "RUST_LOG=info,libp2p_mdns=off,n42::cl::rejoin=debug,n42_consensus::protocol::pacemaker=debug"
    N42_VALIDATOR_KEY=@$KEY N42_P2P_KEY=@$DIR/keys/p2p.hex N42_TRUSTED_PEERS=$(peers)
    N42_DATA_DIR=$H/consensus N42_CONSENSUS_PORT=$P_CONS N42_STARHUB_PORT=$P_HUB N42_LISTEN_IP=$IP
    N42_ENABLE_MDNS=0 N42_ENABLE_DHT=0 N42_MEM_LOG_SECS=60 N42_H2_IDENTIFY_PRIVATE=1 N42_NO_AUTO_CONNECT=1)
}
ALLOW="N42_VALIDATOR_KEY N42_P2P_KEY N42_TRUSTED_PEERS N42_DATA_DIR N42_CONSENSUS_PORT N42_STARHUB_PORT N42_LISTEN_IP N42_ENABLE_MDNS=0 N42_ENABLE_DHT=0 N42_MEM_LOG_SECS N42_H2_IDENTIFY_PRIVATE=1 N42_NO_AUTO_CONNECT=1"
CMD=(${CPUS:+taskset -c $CPUS} $BIN node --chain $G --datadir $H/reth --disable-discovery --addr $IP
  --port $P_EL --max-inbound-peers 0 --max-outbound-peers 0 --http --http.addr 127.0.0.1 --http.port $P_HTTP
  --authrpc.addr 127.0.0.1 --authrpc.port $P_AUTH --ipcdisable --engine.persistence-threshold 0 --color never)
height() { curl -s -m 2 -X POST -H 'content-type: application/json' --data '{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}' http://127.0.0.1:$P_HTTP | python3 -c "import json,sys
try: print(int(json.load(sys.stdin)['result'],16))
except Exception: print('-')" 2>/dev/null; }
PID=""
start() { # $1 = tag, $2 = floor or empty
  mkenv; local allow=$ALLOW
  [ -n "${2:-}" ] && { ENVS+=(N42_CONSENSUS_VOTE_FLOOR=$2); allow="$allow N42_CONSENSUS_VOTE_FLOOR=$2"; }
  for p in $P_CONS $P_EL $P_HTTP $P_AUTH $P_HUB; do ss -ltnu | grep -q ":$p\b" && { log "ABORT: port $p held"; exit 1; }; done
  cd $H; env -i "${ENVS[@]}" setsid "${CMD[@]}" >> $DIR/node-$1.log 2>&1 < /dev/null &
  PID=$!; echo $PID > $DIR/node.pid; log "$1: started pid $PID floor ${2:-none} height_before $(height)"
}
term() { # $1 = tag
  local h; h=$(height); kill -TERM $PID; local t=$(date +%s%N); while kill -0 $PID 2>/dev/null; do sleep 0.05; done
  log "$1: SIGTERM exit after $(( ($(date +%s%N) - t) / 1000000 )) ms; height before stop $h"
  verify_stopped "$1"
}
# A stop counts only when it is verified: no process left on this datadir (found by its command line, not by the
# pid file) and all five ports closed.
verify_stopped() {
  local left="" p c held=""
  for p in $(pgrep -u $(id -un) -x "$(basename $BIN | cut -c1-15)" 2>/dev/null); do
    c=$(tr '\0' ' ' < /proc/$p/cmdline 2>/dev/null); case "$c" in *"--datadir $H/reth "*) left="$left $p";; esac
  done
  for p in $P_CONS $P_EL $P_HTTP $P_AUTH $P_HUB; do ss -ltnu | grep -q ":$p\b" && held="$held $p"; done
  if [ -z "$left" ] && [ -z "$held" ]; then log "$1: stop verified (no process on $H, ports closed)"
  else log "$1: STOP NOT VERIFIED: processes [$left ] ports held [$held ]"; exit 1; fi
}
sample() {
  local rss=- ; [ -n "$PID" ] && rss=$(awk '/VmRSS/{print $2}' /proc/$PID/status 2>/dev/null)
  printf '%s\t%s\trss_kb=%s\tdu_kb=%s\tdata_free_kb=%s\tmemavail_kb=%s\tswap_used_kb=%s\theight=%s\n' "$(date +%s)" "$(date +%T)" "${rss:--}" \
    "$(du -sk $H 2>/dev/null | cut -f1)" "$(df -k --output=avail /data | tail -1 | tr -d ' ')" \
    "$(awk '/MemAvailable/{print $2}' /proc/meminfo)" "$(awk '/SwapTotal/{t=$2}/SwapFree/{f=$2}END{print t-f}' /proc/meminfo)" "$(height)" >> $SAMPLES
}
if [ "$DRY" = dry ]; then mkenv; log "DRY: env names: $(printf '%s\n' "${ENVS[@]}" | cut -d= -f1 | tr '\n' ' ')"; log "DRY: cmd ${CMD[*]}"; exit 0; fi
stopreq && { log "stop trigger present before start"; exit 1; }
if [ $FIRST = 1 ]; then
  mkdir -m 700 -p $H; log "init from $BUNDLE"; t=$(date +%s)
  ( umask 077; /usr/bin/time -v ${CPUS:+taskset -c $CPUS} $INIT --chain $G --datadir $H/reth --bundle $BUNDLE \
      --n42-data-dir $H/consensus > $DIR/init.log 2> $DIR/init.err )
  rc=$?; log "init rc $rc in $(( $(date +%s) - t )) s; $(grep -h 'CP1 init done' $DIR/init.log $DIR/init.err | cut -c1-200); $(grep 'Maximum resident' $DIR/init.err | tr -s ' ')"
  [ $rc = 0 ] || { log "ABORT: init failed"; exit 1; }
  [ -e $H/consensus/epoch_schedule.json ] && { log "ABORT: epoch_schedule.json after init"; exit 1; }
fi
start ${TAG:-t0} ${FLOOR:-}; n=0; next_sample=0
while :; do
  now=$(date +%s)
  stopreq && { log "stop trigger"; break; }
  kill -0 $PID 2>/dev/null || { log "node EXITED unexpectedly"; sample; log "highest signed after exit: $(signed)"; exit 1; }
  [ $now -ge $next_sample ] && { sample; next_sample=$((now + 60)); }
  if [ -e $DIR/restart ]; then
    rm -f $DIR/restart; n=$((n + 1)); term restart$n; log "highest signed after restart$n stop: $(signed)"; sleep 10; start restart$n
  fi
  sleep 1
done
term stop; sample
log "highest signed after stop: $(signed)"; touch $DIR/done
