#!/bin/bash
# mxevm-envcheck.sh <client> <pid> [<pid> ...]  -- client: gov5 | rs | n42-26
# Reads /proc/<pid>/environ of each process (only your own processes are readable) and checks every N42_* name
# against that client's allowed set from mxevm.conf (ENV_ALLOWED_GOV5 / ENV_ALLOWED_RS / ENV_ALLOWED_N26).
# A set is space-separated tokens: NAME=VALUE allows exactly that value, NAME allows any value.
# Prints one line per process and a final "envcheck <client>: OK|VIOLATION ..." line; exit 0 OK, 1 violation, 2 error.
# Non-N42_* names (TWIG_NO_SIMD, GODEBUG) are not checked. The runner calls it for rs after every start and restart
# (both n42 and h2_validator); gov5 and n42-26 run it on their own processes and report the output.
set -u; D=/data/n42-build/audit-notes/devnet; . ${MXE_CONF:-$D/mxevm.conf}
C=${1:?client}; shift
case $C in gov5) AL=$ENV_ALLOWED_GOV5;; rs) AL=$ENV_ALLOWED_RS;; n42-26) AL=$ENV_ALLOWED_N26;; *) echo "unknown client $C"; exit 2;; esac
bad=0
for p in "$@"; do
  [ -r /proc/$p/environ ] || { echo "envcheck $C pid $p: environ not readable"; exit 2; }
  cmd=$(tr '\0' ' ' < /proc/$p/cmdline | cut -c1-80); v=""
  while IFS= read -r kv; do
    n=${kv%%=*}; ok=0
    for t in $AL; do
      if [[ $t == *=* ]]; then [ "$kv" = "$t" ] && ok=1; else [ "$n" = "$t" ] && ok=1; fi
    done
    [ $ok = 1 ] || v="$v $n"
  done < <(tr '\0' '\n' < /proc/$p/environ | /usr/bin/grep -a '^N42_')
  if [ -n "$v" ]; then echo "envcheck $C pid $p ($cmd): NOT ALLOWED:$v"; bad=1
  else echo "envcheck $C pid $p ($cmd): ok ($(tr '\0' '\n' < /proc/$p/environ | /usr/bin/grep -ac '^N42_') N42_* names, all allowed)"; fi
done
[ $bad = 0 ] && echo "envcheck $C: OK ($# processes)" || echo "envcheck $C: VIOLATION"
exit $bad
