#!/bin/bash
# The all-rs dry run of mxevm (five rs members, ports +100, chain 4247, no follower). Queues on the round lock
# (blocking flock), then cuts and inits with T0 = now + MXE_DRY_LEAD (default 240 s) and runs mxevm-run.sh while
# still holding the lock.   Usage: setsid mxevm-dry.sh <round> > <round>.dry.out 2>&1 &
set -u; D=/data/n42-build/audit-notes/devnet; R=${1:?round}
export MXE_ALLRS=1 MXE_PORT_OFFSET=${MXE_PORT_OFFSET:-100} MXE_CHAIN_ID=${MXE_CHAIN_ID:-4247} MXE_FOLLOWER=0 MXE_MIN_LEAD=180
exec taskset -c 192-226,228-255 flock -o $D/.round.lock bash -c '
  T0=$(( $(date +%s) + ${MXE_DRY_LEAD:-240} )); echo "$(date +%T) lock held; arming '"$R"' T0 $T0"
  NOARM=1 bash '"$D"'/mxevm-arm.sh '"$R"' $T0 || exit 1
  MX_LOCKED=1 exec bash '"$D"'/mxevm-run.sh '"$R"' $T0 > '"$D/$R"'.out 2>&1 < /dev/null'
