#!/bin/bash
# rs-n7-launcher.sh: rs members m2-m4 of the live 7-validator chain 94 (n7h t-final, genesis 0x359df452…9670).
# Derived from the mxrp path-2 rehearsal launcher (mxrp-rs.sh). It prints no key material; key files are read in place by the binaries.
# Environment (all required unless a default is shown):
#   N7_ROOT     datadir root; member i lives in $N7_ROOT/m<i> (el/, consensus/, node.key, logs)
#   N7_GENESIS  the chain-94 n7 genesis file
#   N7_KEYDIR   directory holding member<i>.key (mode 0600)
#   N7_BIN      the rs pin directory (default /data/n42-build/bin-rs-c603986; SHA256SUMS checked)
#   N7_PEERS    peers file, one /ip4/.../tcp/<port>/p2p/<id> line per member
#   N7_MAXV     file with one line per key: "<index> <highest VIEW that key ever signed>" (vote, commit vote, proposal or Timeout)
#   N7_IP       listen address (default 127.0.0.1); N7_CPUS taskset list (default: all)
#   N7_GOV5_PREP_PORT_BASE  gov5's preparation-node tcp port base (default 32180; member i on base + i), refused while open here
#   N7_TEST_FLOOR_MIN  dry runs on a test chain only (refused on chain 94): replaces the live floor minimum
# Ports for member i: libp2p tcp 30740+i, RPC 20180+i, WS 20580+i, authrpc 20380+i, EL p2p 20480+i (override with N7_PORT_BASE_* if ops moves them).
#   check <i> <floor|none>   run every refusal check, start nothing (works before the datadir exists, except "none")
#   init <i> <bundle dir>    n42-init-snapshot init --bundle into an empty member
#   start <i> <floor|none>   checks, then EL, then validator
#   stop <i>...              SIGTERM validator then EL, waits up to 60 s each
#   votelog <i>              the member's journal watermarks (highest signed VIEW) after a stop
set -u
FLOOR_MIN=14742944
# Dry runs on a TEST chain only: N7_TEST_FLOOR_MIN replaces the live minimum, and is refused when the genesis is chain 94.
if [ -n "${N7_TEST_FLOOR_MIN:-}" ]; then
  cid=$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["config"]["chainId"])' "${N7_GENESIS:?}") || exit 2
  [ "$cid" != 94 ] || { echo "REFUSE: N7_TEST_FLOOR_MIN is set and the genesis is chain 94 (read from the genesis content). Unset it."; exit 2; }
  [[ "$N7_TEST_FLOOR_MIN" =~ ^[0-9]+$ ]] || { echo "REFUSE: N7_TEST_FLOOR_MIN is not a number"; exit 2; }
  FLOOR_MIN=$N7_TEST_FLOOR_MIN
  TESTMIN_NOTE="WARNING: N7_TEST_FLOOR_MIN=$N7_TEST_FLOOR_MIN replaces the live floor minimum 14742944 (chain id $cid). TEST CHAIN ONLY, never in the cutover."
  echo "$TESTMIN_NOTE" >&2
fi
: "${N7_ROOT:?}" "${N7_GENESIS:?}" "${N7_KEYDIR:?}" "${N7_PEERS:?}" "${N7_MAXV:?}"
B=${N7_BIN:-/data/n42-build/bin-rs-c603986}; IP=${N7_IP:-127.0.0.1}; CPUS=${N7_CPUS:-}
JWT=$N7_ROOT/jwt.hex; R=$N7_ROOT/records; mkdir -p $N7_ROOT $R
log() { echo "$(date -u +%FT%TZ) $*" | tee -a $R/launcher.log; }
[ -n "${TESTMIN_NOTE:-}" ] && log "$TESTMIN_NOTE" > /dev/null
run() { if [ -n "$CPUS" ]; then taskset -c $CPUS "$@"; else "$@"; fi; }
# xrun: the same, replacing the shell, so that the pid written to <f>.pid IS the node process (finding R4)
xrun() { if [ -n "$CPUS" ]; then exec taskset -c $CPUS "$@"; else exec "$@"; fi; }
# every live process of member $1 whose command line names its datadir (the binaries, whatever started them)
member_pids() { local q; for q in /proc/[0-9]*; do { tr '\0' ' ' < $q/cmdline; } 2>/dev/null | /usr/bin/grep -qE -- "--datadir $N7_ROOT/m$1/(el|consensus) " && echo ${q#/proc/}; done; }
member_ports_open() { local p; for p in $((30740 + $1)) $((20180 + $1)) $((20380 + $1)) $((20480 + $1)) $((20580 + $1)); do ss -Hltun "sport = :$p" | /usr/bin/grep -q . && return 0; done; return 1; }
pid_alive() { [ -n "$1" ] && kill -0 "$1" 2>/dev/null; }
(cd $B && sha256sum -c --quiet SHA256SUMS) || { log "REFUSE: SHA256SUMS mismatch in $B"; exit 2; }
chk_i() { case $1 in 2|3|4) ;; *) log "REFUSE: rs runs members 2-4 only"; exit 2;; esac; }
check() {
  local i=$1 floor=$2 m=$N7_ROOT/m$1 key=$N7_KEYDIR/member$1.key maxv
  [ "$(stat -c %a $key 2>/dev/null)" = 600 ] || { log "REFUSE m$i: key file missing or mode not 0600"; return 2; }
  pid_alive "$(cat $m/v.pid 2>/dev/null)" && { log "REFUSE m$i: already running"; return 2; }
  maxv=$(awk -v k=$i '$1 == k {print $2}' $N7_MAXV)
  [[ "$maxv" =~ ^[0-9]+$ ]] || { log "REFUSE m$i: no MAX_SIGNED_VIEW line for key $i in $N7_MAXV"; return 2; }
  if [ "$floor" = none ]; then
    [ -s $m/consensus/vote-log.bin ] || { log "REFUSE m$i: no journal; a floor is required"; return 2; }
  else
    [[ "$floor" =~ ^[0-9]+$ ]] || { log "REFUSE m$i: floor is not a number"; return 2; }
    [ "$floor" -gt "$maxv" ] || { log "REFUSE m$i: floor $floor not above MAX_SIGNED_VIEW $maxv of key $i"; return 2; }
    [ "$floor" -ge $FLOOR_MIN ] || { log "REFUSE m$i: floor $floor below the live minimum $FLOOR_MIN"; return 2; }
    # a new floor over an existing journal (raising the floor on a restart): it must be above everything the journal signed
    if [ -s $m/consensus/vote-log.bin ]; then
      jv=$(python3 -I /data/n42-build/audit-notes/devnet/mxup-votelog.py $m/consensus 2>/dev/null | sed -nE 's/.*: vote ([0-9]+) commit\/timeout ([0-9]+) .*/\1 \2/p' | tr ' ' '\n' | sort -n | /usr/bin/tail -n 1)
      [[ "$jv" =~ ^[0-9]+$ ]] || { log "REFUSE m$i: the journal's highest signed VIEW cannot be read"; return 2; }
      [ "$floor" -gt "$jv" ] || { log "REFUSE m$i: floor $floor not above $jv, the highest VIEW in this member's journal (restart with none, or raise the floor)"; return 2; }
    fi
  fi
  for p in $((30740 + i)) $((20180 + i)) $((20380 + i)) $((20480 + i)) $((20580 + i)); do
    ss -Hltun "sport = :$p" | /usr/bin/grep -q . && { log "REFUSE m$i: port $p is held"; return 2; }; done
  for q in /proc/[0-9]*; do { tr '\0' ' ' < $q/cmdline; } 2>/dev/null | /usr/bin/grep -F "$N7_KEYDIR/member$i." | /usr/bin/grep -q 'member[0-9]\.ke[y]' && { log "REFUSE m$i: key in use by pid ${q#/proc/}"; return 2; }; done
  # the same key under another path (a copy): any small file named on a command line with the same content
  for q in /proc/[0-9]*; do for a in $({ tr '\0' '\n' < $q/cmdline; } 2>/dev/null | /usr/bin/grep -E '^/' | /usr/bin/grep -vxF "$key"); do
    [ -f "$a" ] && [ "$(stat -c %s "$a" 2>/dev/null)" = "$(stat -c %s $key)" ] && cmp -s "$a" $key && { log "REFUSE m$i: a copy of the key is in use by pid ${q#/proc/}"; return 2; }; done; done
  # gov5's preparation node for this key (the walk to the floor) listens on N7_GOV5_PREP_PORT_BASE + i on its host; if that is
  # this host and the port is open, gov5 still runs key i. On another host the operator checks it (manual, "stop keys 2-6").
  gp=$(( ${N7_GOV5_PREP_PORT_BASE:-32180} + i )); ss -Hltn "sport = :$gp" | /usr/bin/grep -q . && { log "REFUSE m$i: gov5's preparation port $gp is open here: key $i is still running in gov5"; return 2; }
  log "check m$i PASS floor=$floor max_signed=$maxv"; return 0
}
[ -f $JWT ] || (umask 077; head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > $JWT)
cmd=${1:?cmd}; shift
case $cmd in
check) chk_i $1; check $1 $2; exit $? ;;
init)
  i=$1; BUN=$2; chk_i $i; m=$N7_ROOT/m$i; [ -e $m/el ] && { log "REFUSE m$i: $m/el exists"; exit 2; }; mkdir -p $m
  [ -e $m/node.key ] || { (umask 077; head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > $m/node.key); $B/h2_keygen --libp2p-peer-id-file $m/node.key > $m/peer-id; }
  log "m$i init from $BUN (tool $(cut -c1-9 $B/COMMIT)); peer id $(cat $m/peer-id)"
  run /usr/bin/time -v -o $m/init.time $B/n42-init-snapshot init --datadir $m/el --chain $N7_GENESIS --bundle $BUN --consensus-datadir $m/consensus > $m/init-bundle.log 2>&1; rc=$?
  log "m$i init rc=$rc $(/usr/bin/grep -E 'Elapsed|Maximum resident' $m/init.time | sed 's/^\s*//' | tr '\n' ' ')"; /usr/bin/tail -n 6 $m/init-bundle.log; exit $rc ;;
start)
  i=$1; floor=$2; chk_i $i; check $i $floor || exit 2; m=$N7_ROOT/m$i
  for f in v el; do [ -f $m/$f.log ] && mv $m/$f.log $m/$f.log.$(date -u +%Y%m%dT%H%M%S); done
  env -i PATH=/usr/bin:/bin HOME=$HOME setsid bash -c "$(declare -f xrun); CPUS='$CPUS'; xrun $B/n42 node --datadir $m/el --chain $N7_GENESIS \
    --authrpc.addr 127.0.0.1 --authrpc.port $((20380 + i)) --authrpc.jwtsecret $JWT \
    --http --http.addr 127.0.0.1 --http.port $((20180 + i)) --http.api eth,net,web3,txpool --ws --ws.addr 127.0.0.1 --ws.port $((20580 + i)) --ws.api eth,net,web3 \
    --addr 127.0.0.1 --port $((20480 + i)) --disable-discovery --max-inbound-peers 0 --max-outbound-peers 0 --disable-tx-gossip \
    --ipcdisable --txpool.pending-max-count 50000 --txpool.queued-max-count 50000 --txpool.max-account-slots 64" >> $m/el.log 2>&1 < /dev/null &
  echo $! > $m/el.pid
  for k in $(seq 1 240); do ss -ltn | /usr/bin/grep -q "127.0.0.1:$((20380 + i)) " && break; sleep 0.5; done
  peers=(); for a in $(/usr/bin/grep -v '^#' $N7_PEERS | /usr/bin/grep -v "/tcp/$((30740 + i))/"); do peers+=(--peer $a); done
  fl=(); [ "$floor" != none ] && fl=(--consensus.vote-floor $floor)
  env -i PATH=/usr/bin:/bin HOME=$HOME RUST_LOG=info,n42=debug setsid bash -c "$(declare -f xrun); CPUS='$CPUS'; xrun $B/h2_validator --datadir $m/consensus --chain $N7_GENESIS --index $i \
    --bls-key-file $N7_KEYDIR/member$i.key --node-key $m/node.key \
    --el http://127.0.0.1:$((20380 + i)) --el-rpc http://127.0.0.1:$((20180 + i)) --jwt $JWT \
    --listen /ip4/$IP/tcp/$((30740 + i)) --propose ${peers[*]} ${fl[*]}" >> $m/v.log 2>&1 < /dev/null &
  echo $! > $m/v.pid; sleep 3
  pid_alive $(cat $m/el.pid) && pid_alive $(cat $m/v.pid) || { log "m$i: a process died at start"; exit 5; }
  for k in $(seq 1 60); do sed -E 's/\x1b\[[0-9;]*m//g' $m/v.log | /usr/bin/grep -aqE '^settlement   : (split|legacy)' && break; sleep 0.5; done
  log "m$i started floor=$floor"; sed -E 's/\x1b\[[0-9;]*m//g' $m/v.log | /usr/bin/grep -aE '^(vote floor   :|cp1 anchor   :|execution    :|settlement   :)' | tee -a $R/launcher.log ;;
stop)
  # SIGTERM to the validator, then the EL, found by their datadir on the command line (not by a pid file alone); up to 60 s each,
  # then SIGKILL. Ends with a verification: no process of the member left and its five ports closed, or exit 6.
  for i in "$@"; do chk_i $i; done; rc=0
  for i in "$@"; do
    for f in consensus el; do
      pids=$(for q in $(member_pids $i); do { tr '\0' ' ' < /proc/$q/cmdline; } 2>/dev/null | /usr/bin/grep -q -- "--datadir $N7_ROOT/m$i/$f " && echo $q; done)
      [ -n "$pids" ] || { log "m$i $f: not running"; continue; }
      kill -TERM $pids 2>/dev/null
      for k in $(seq 1 60); do alive=; for q in $pids; do pid_alive $q && alive=1; done; [ -z "$alive" ] && break; sleep 1; done
      if [ -n "$alive" ]; then kill -KILL $pids 2>/dev/null; sleep 1; log "m$i $f: forced SIGKILL (pids $pids)"; else log "m$i $f: exited on SIGTERM (pids $pids)"; fi
    done
    left=$(member_pids $i | tr '\n' ' ')
    if [ -n "$left" ] || member_ports_open $i; then log "m$i: NOT STOPPED (pids: ${left:-none}; a port still open: $(member_ports_open $i && echo yes || echo no))"; rc=6
    else log "m$i: stopped and verified (no process, ports closed)"; fi
  done; exit $rc ;;
votelog) python3 -I /data/n42-build/audit-notes/devnet/mxup-votelog.py $N7_ROOT/m$1/consensus ;;
*) echo "unknown $cmd"; exit 2 ;;
esac
