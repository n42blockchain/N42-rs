#!/bin/bash
# mxevm-rs.sh: launches rs members in the RUNBOOK forms (docs/TESTNET_V13_UPGRADE.md section 2, as tr1b-run.sh does),
# never profile1-round.sh (which uses --http.api ...,debug and a literal --bls-key; profile1-round.sh is used for
# `init` only: n42 init, the test keys in 0600 files, peer ids).
#   mxevm-rs.sh start <leg dir> <i> <first 0|1> <fallback 0|1>   EL then validator; --consensus.vote-floor 0 only
#                                                                 when first=1; env -i PATH HOME RUST_LOG (+ FB_RS on
#                                                                 FB_RS_MEMBER when fallback=1); then the env and
#                                                                 cmdline checks; exit 5 on a violation
#   mxevm-rs.sh stop  <leg dir> <i>...    SIGTERM validator then EL (by pid files), 45 s each, reports a forced kill
#   mxevm-rs.sh kill9 <leg dir> <i>       SIGKILL both processes of member i (by pid files)
#   mxevm-rs.sh check <leg dir> <i>       the env and cmdline checks only
# Ports, member i: libp2p 30700+OFF+i, RPC 20140+OFF+i, authrpc 20340+OFF+i, EL p2p 20440+OFF+i (OFF = MXE_PORT_OFFSET).
set -u; D=/data/n42-build/audit-notes/devnet; . ${MXE_CONF:-$D/mxevm.conf}
CPUS=192-226,228-255; OFF=$MXE_PORT_OFFSET; B=$RS_BIN
cmd=${1:?cmd}; L=${2:?leg dir}; shift 2
pid_ok() { [ -n "$1" ] && [ -r /proc/$1/cmdline ] && tr '\0' ' ' < /proc/$1/cmdline | /usr/bin/grep -q -- "--datadir $L/m"; }
checks() { local i=$1 pe pv; pe=$(cat $L/m$i/el.pid 2>/dev/null); pv=$(cat $L/m$i/v.pid 2>/dev/null)
  pid_ok "$pe" && pid_ok "$pv" || { echo "member $i: processes not running (el '$pe' v '$pv')"; return 5; }
  bash $D/mxevm-envcheck.sh rs $pe $pv | /usr/bin/tail -n 3; local a=${PIPESTATUS[0]}
  bash $D/mxevm-cmdcheck.sh rs $pe $pv | /usr/bin/tail -n 3; local b=${PIPESTATUS[0]}
  [ $a = 0 ] && [ $b = 0 ] || return 5; }
case $cmd in
start)
  i=$1; first=$2; fb=$3; m=$L/m$i; G=$L/genesis.json
  chmod 600 $m/bls.key $m/node.key $L/jwt.hex
  extra=""; [ "$fb" = 1 ] && [ "$i" = "$FB_RS_MEMBER" ] && extra="$FB_RS"
  for f in v el; do [ -f $m/$f.log ] && mv $m/$f.log $m/$f.log.$(date -u +%Y%m%dT%H%M%S); done
  env -i PATH=/usr/bin:/bin HOME=$HOME $extra setsid taskset -c $CPUS \
  $B/n42 node --datadir $m/el --chain $G \
    --authrpc.addr 127.0.0.1 --authrpc.port $((20340 + OFF + i)) --authrpc.jwtsecret $L/jwt.hex \
    --http --http.addr 127.0.0.1 --http.port $((20140 + OFF + i)) --http.api eth,net,web3,txpool \
    --port $((20440 + OFF + i)) --disable-discovery --max-inbound-peers 0 --max-outbound-peers 0 --disable-tx-gossip \
    --ipcdisable > $m/el.log 2>&1 < /dev/null &
  echo $! > $m/el.pid
  for k in $(seq 1 120); do ss -ltn | /usr/bin/grep -q ":$((20340 + OFF + i)) " && break; sleep 0.5; done
  peers=(); for j in $MXE_RS_ALL; do [ $j = $i ] || peers+=(--peer /ip4/127.0.0.1/tcp/$((30700 + OFF + j))/p2p/$(cat $L/m$j/peer-id)); done
  for a in $(cat $L/peers-m$i.txt 2>/dev/null); do peers+=(--peer $a); done
  # A binary that requires the allowlist on profile 1 gets it: every peer is listed with its id.
  $B/examples/h2_validator --help 2>&1 | /usr/bin/grep -q -- --p2p.open && peers+=(--p2p.allowlist)
  floor=(); [ "$first" = 1 ] && floor=(--consensus.vote-floor 0)
  env -i PATH=/usr/bin:/bin HOME=$HOME RUST_LOG=${MXE_RUST_LOG:-info,n42=debug} $extra setsid taskset -c $CPUS \
  $B/examples/h2_validator --datadir $m/consensus --chain $G --index $i \
    --bls-key-file $m/bls.key --node-key $m/node.key \
    --el http://127.0.0.1:$((20340 + OFF + i)) --el-rpc http://127.0.0.1:$((20140 + OFF + i)) --jwt $L/jwt.hex \
    --listen /ip4/127.0.0.1/tcp/$((30700 + OFF + i)) --propose "${peers[@]}" "${floor[@]}" > $m/v.log 2>&1 < /dev/null &
  echo $! > $m/v.pid; sleep 3
  echo "member $i up: el $(cat $m/el.pid) v $(cat $m/v.pid) floor ${floor[*]:-none} env ${extra:-none}"
  checks $i; exit $? ;;
check) checks $1; exit $? ;;
stop)
  for f in v el; do for i in "$@"; do p=$(cat $L/m$i/$f.pid 2>/dev/null); pid_ok "$p" && kill -TERM $p; done
    for i in "$@"; do p=$(cat $L/m$i/$f.pid 2>/dev/null); pid_ok "$p" || continue
      for k in $(seq 1 45); do kill -0 $p 2>/dev/null || break; sleep 1; done
      if kill -0 $p 2>/dev/null; then kill -KILL $p; echo "member $i $f: FORCED SIGKILL after 45 s"; else echo "member $i $f: exited on SIGTERM (${k} s)"; fi
    done; done ;;
kill9)
  i=$1; for f in v el; do p=$(cat $L/m$i/$f.pid 2>/dev/null); pid_ok "$p" && kill -KILL $p && echo "member $i $f pid $p SIGKILLed"; done
  for k in $(seq 1 50); do pid_ok "$(cat $L/m$i/v.pid)" || pid_ok "$(cat $L/m$i/el.pid)" || break; sleep 0.1; done ;;
*) echo "unknown command $cmd"; exit 2 ;;
esac
