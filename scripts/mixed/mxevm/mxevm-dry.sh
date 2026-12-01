#!/bin/bash
# The all-rs dry run of mxevm (five rs members, ports +100, chain 4247, no follower): waits for the round lock to be
# free, then arms with T0 = now + MXE_DRY_LEAD (default 240 s). Usage: mxevm-dry.sh <round> [extra env via the caller]
set -u; D=/data/n42-build/audit-notes/devnet; R=${1:?round}
export MXE_ALLRS=1 MXE_PORT_OFFSET=${MXE_PORT_OFFSET:-100} MXE_CHAIN_ID=${MXE_CHAIN_ID:-4247} MXE_FOLLOWER=0 MXE_MIN_LEAD=180
until flock -n $D/.round.lock true; do sleep 10; done
T0=$(( $(date +%s) + ${MXE_DRY_LEAD:-240} ))
echo "$(date +%T) lock free; arming $R T0 $T0"; bash $D/mxevm-arm.sh $R $T0
