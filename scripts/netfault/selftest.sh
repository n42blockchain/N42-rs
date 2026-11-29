#!/usr/bin/env bash
# Copyright (c) 2017-2025 N42 Contributors
# SPDX-License-Identifier: Apache-2.0 OR MIT
#
# Runs the netfault self-test (two toy TCP members, no N42 binaries). Exit 0 on pass.
#
#   NETFAULT_CPUS          CPU list for taskset (default 32-63; empty = no pinning)
#   NETFAULT_LOCK          shared-CPU lock file to hold while running
#                          (default /data/n42-build/cu1/LOCK when that directory exists; empty = none)
#   NETFAULT_LOCK_OWNER    text written into the lock (default netfault-selftest-<pid>)
#   NETFAULT_LOCK_WAIT_S   how long to wait for the lock (default 1800)
#   NETFAULT_SELFTEST_BASE port base for the toy (default 26800: proxy 26801/26810, toy 26890/26891)
#   NETFAULT_SELFTEST_DIR  log directory (default scripts/netfault/.selftest)
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cpus="${NETFAULT_CPUS-32-63}"
default_lock=""
[ -d /data/n42-build/cu1 ] && default_lock=/data/n42-build/cu1/LOCK
lock="${NETFAULT_LOCK-$default_lock}"
owner="${NETFAULT_LOCK_OWNER:-netfault-selftest-$$}"

release() {
  if [ -n "$lock" ] && [ -f "$lock" ] && [ "$(cat "$lock" 2>/dev/null)" = "$owner" ]; then
    rm -f "$lock"
  fi
}

if [ -n "$lock" ]; then
  deadline=$(( $(date +%s) + ${NETFAULT_LOCK_WAIT_S:-1800} ))
  while :; do
    if [ ! -e "$lock" ] && ( set -o noclobber; echo "$owner" > "$lock" ) 2>/dev/null; then
      break
    fi
    if [ "$(date +%s)" -ge "$deadline" ]; then
      echo "selftest: lock $lock still held by '$(cat "$lock" 2>/dev/null)'; giving up" >&2
      exit 3
    fi
    sleep 5
  done
  trap release EXIT INT TERM
  echo "selftest: holding $lock as $owner"
fi

pin=()
[ -n "$cpus" ] && pin=(taskset -c "$cpus")
"${pin[@]}" python3 "$here/selftest.py"
