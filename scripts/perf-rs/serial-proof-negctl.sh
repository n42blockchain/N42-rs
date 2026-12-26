#!/bin/bash
# serial-proof-negctl.sh <exec|root|cexec> <kept dir | leg tag>
# The real negative controls of serial_replay (doc: bin/n42/examples/serial_replay.rs on perf/serial-proof).
# `--tamper-at` (serial-proof.sh step 2) only flips a byte of the tool's own result: it proves the comparison and
# exit-code plumbing, nothing about execution or the root. These two replay a chain that really disagrees with plain
# serial execution, produced by a bench-only shortcut, and the tool must catch it:
#   exec  a chain produced with N42_CEILING_SKIP_EXEC=1 on every node: the batches' direct transfers read stand-in
#         balances instead of the parent's state (engine-types direct_transfer.rs, ceiling_skip_exec). The knob acts
#         ONLY on the parallel path: a block built serially under the knob is executed normally and is not a control
#         case. Expected (rule of 2026-12-14, coordinator; derived from the NODE LOG only, never from the tool's
#         output): the first block whose kept el.log line "parallel step number=N parallel=true" shows
#         direct_hits_total > 0 (the counter is cumulative, so this is the first block with direct hits) is reported
#         as a state-root mismatch, and every earlier block matches. The first rule ("first block with txs >= 1")
#         was wrong: setup blocks with transactions are built serially (CTRL slot, BISECT.md "Slot CTRL").
#   cexec a chain produced with N42_PARALLEL_CONTRACTS=1 N42_CEILING_SKIP_CONTRACT_EXEC=1 on every node (perf/parallel-
#         contracts, parallel_contracts.rs): in a parallel step's contract groups one contract call's storage write is
#         corrupted. Expected (same rule: from the NODE LOG only): the first block whose kept el.log line "parallel step
#         number=N parallel=true" shows contract_txs_batched > 0 (a per-block count; parallel=true because a refused
#         step rebuilds the block serially) is reported as a state-root mismatch, and every earlier block matches.
#   root  a chain produced with N42_CEILING_SKIP_ROOT=1 on every node: every block apply's root is a stand-in
#         (twig-core qmdb_compat.rs, ceiling_stand_in), empty blocks included (the reward account is rewritten).
#         Expected: a state-root mismatch at block 1, the first block whose result a header carries.
#
# Producing the chains (NOT done here; this script never starts a fleet). In an rs perf slot, one af-run.sh stage per
# knob, its datadir kept by serial-keep.sh started for that stage's tag just before the stage:
#   TAG=NCX STAGES="exec:N42_CEILING_SKIP_EXEC=1" bash af-run.sh   + serial-keep.sh NCXexec  (leg ...T16NCXexecaMEMF)
#   TAG=NCR STAGES="root:N42_CEILING_SKIP_ROOT=1" bash af-run.sh   + serial-keep.sh NCRroot  (leg ...T16NCRrootaMEMF)
# (the stage env reaches every node: the knob's own doc says EVERY node of the chain must set it). The kept dir's
# el.env must show the knob, which this script checks.
#
# The replay runs until the first mismatch (--max-mismatches 1) or the durable head (then MISSED).
# Runs INSIDE an rs slot (the caller holds /data/n42-build/perf/SLOT.lock; this script never takes it).
# Last line: serial-proof-negctl <mode> CAUGHT|MISSED first_mismatch=<n> expected=<n> ...; exit 0 only when CAUGHT.
set -u
BOUNDARY='-- proves parallel-only code against the shared serial core; EVM, receipts root, QMDB key/value encoding and tree core are shared and are covered only by gov5 vectors and mixed production'
MODE=${1:?exec|root|cexec}; ARG=${2:?kept dir or leg tag}
case $MODE in exec) KNOB=N42_CEILING_SKIP_EXEC ;; root) KNOB=N42_CEILING_SKIP_ROOT ;;
  cexec) KNOB=N42_CEILING_SKIP_CONTRACT_EXEC ;; *) echo "mode exec|root|cexec, not $MODE"; exit 2 ;; esac
case $ARG in /*) K=$ARG ;; *) K=/data/blockchain/rust-serialproof/$ARG ;; esac
SP=${SP_BIN:-$(ls -td /data/n42-build/perf/rs/bins/serialproof-*/serial_replay 2>/dev/null | head -1)}
N42=${SP_N42:-/data/n42-build/perf/rs/bins/41ca44106/n42}
CPUS=0-98,100-226,228-255; LOADED=${SP_NEG_LOADED_TXS:-1}; RT=${SP_RECOVER_THREADS:-32}
say() { printf '%s serial-proof-negctl %s: %s\n' "$(date -u +%FT%TZ)" "$MODE" "$*" | if [ -d "$K" ]; then tee -a "$K/serial-proof-negctl.log"; else cat; fi >&2; }
notrun() { say "$* $BOUNDARY"; echo "serial-proof-negctl $MODE NOT RUN: $* $BOUNDARY"; exit 2; }
[ -f "$K/OK" ] && [ ! -e "$K/RACE" ] || notrun "$K has no OK marker, or RACE"
[ -d "$K/el/db" ] && [ -d "$K/el/static_files" ] && [ -f "$K/genesis.json" ] || notrun "$K lacks el/db, el/static_files or genesis.json"
/usr/bin/grep -qE "^${KNOB}=1\$" "$K/el.env" 2>/dev/null || notrun "$K/el.env does not record ${KNOB}=1: not a $MODE control chain"
[ "$MODE" != cexec ] || /usr/bin/grep -qE '^N42_PARALLEL_CONTRACTS=1$' "$K/el.env" 2>/dev/null || notrun "$K/el.env does not record N42_PARALLEL_CONTRACTS=1"
[ -n "$SP" ] && [ -x "$SP" ] || notrun "no serial_replay at $SP"
[ -x "$N42" ] || notrun "no n42 at $N42"
[ -n "$(ps -eo args= | K_EL="$K/el" awk 'index($0, ENVIRON["K_EL"])')" ] && notrun "a process has $K/el on its command line"
# The replay's environment: nothing inherited; the knob that made the chain is NOT set (serial_replay refuses it).
SERIAL=(env -i PATH=/usr/bin:/bin HOME="$HOME" RUST_BACKTRACE=1 RUST_LOG=warn RAYON_NUM_THREADS="$RT")
say "kept $K ($(cat "$K/el.exe" 2>/dev/null)); chain made with ${KNOB}=1; replay $SP ($(sha256sum "$SP" | cut -c1-16))"
GD=$(mktemp -d "$K/genesis-dd.XXXX") || notrun "mktemp"
"${SERIAL[@]}" taskset -c $CPUS "$N42" init --chain "$K/genesis.json" --datadir "$GD" > "$GD.init.log" 2>&1 || notrun "n42 init failed ($GD.init.log)"
T=$K/serial-proof-negctl-$MODE
"${SERIAL[@]}" taskset -c $CPUS "$SP" --datadir "$K/el" --genesis "$K/genesis.json" --genesis-datadir "$GD" \
  --full-blocks 0 --min-compared 1000000000 --max-mismatches 1 --tsv "$T.tsv" > "$T.out" 2> "$T.err"; rc=$?
line=$(/usr/bin/grep -E '^serial-replay executed=' "$T.out" | /usr/bin/tail -n 1)
say "replay exit $rc: ${line:-no summary (see $T.err) $BOUNDARY}"
/usr/bin/grep -E 'FAILED|MISMATCH|REFUSED' "$T.out" "$T.err" | head -3 | while read -r l; do say "$l"; done
f=$(echo "$line" | /usr/bin/grep -oE 'first_mismatch=[0-9a-z]+' | cut -d= -f2)
sm=$(echo "$line" | /usr/bin/grep -oE 'state_mismatches=[0-9]+' | cut -d= -f2)
# Expected block, from the tool's own per-block table: root -> the first compared block; exec -> the first compared
# block with >= LOADED transactions. Every row before the mismatch must have matched on every column.
# exec: the expected block comes from the kept node log, not from the tool (rule of 2026-12-14).
LOGEXP=""
if [ "$MODE" = exec ]; then
  LOGEXP=$(/usr/bin/grep -aoE 'parallel step number=[0-9]+ parallel=true .*direct_hits_total=[0-9]+' "$K/el.log" 2>/dev/null \
    | awk '{n=$3; sub("number=","",n); h=$NF; sub(".*direct_hits_total=","",h); if (h+0 > 0) {print n; exit}}')
  [ -n "$LOGEXP" ] || notrun "no 'parallel step ... parallel=true' line with direct hits in $K/el.log"
  say "expected block from el.log (first parallel=true with direct hits): $LOGEXP"
elif [ "$MODE" = cexec ]; then
  LOGEXP=$(/usr/bin/grep -aoE 'parallel step number=[0-9]+ parallel=true .*contract_txs_batched=[0-9]+' "$K/el.log" 2>/dev/null \
    | awk '{n=$3; sub("number=","",n); c=$NF; sub(".*contract_txs_batched=","",c); if (c+0 > 0) {print n; exit}}')
  [ -n "$LOGEXP" ] || notrun "no 'parallel step ... parallel=true' line with contract_txs_batched > 0 in $K/el.log"
  say "expected block from el.log (first parallel=true with contract_txs_batched > 0): $LOGEXP"
fi
read -r exp first_bad <<< "$(awk -F'\t' -v mode="$MODE" -v t="$LOADED" -v logexp="$LOGEXP" 'NR>1 {
    if (want == "" && mode == "root") want = $1
    if (want == "" && (mode == "exec" || mode == "cexec")) want = logexp
    ok = ($6 == 1 && $7 == 1 && $8 == 1 && $9 == 1 && $12 != "MISMATCH" && $13 == 1 && $14 == 1 && $15 == 1)
    if (!ok && bad == "") bad = $1
  } END { printf "%s %s", (want == "" ? "none" : want), (bad == "" ? "none" : bad) }' "$T.tsv" 2>/dev/null)"
if [ "$rc" = 1 ] && [ -n "$f" ] && [ "$f" = "${exp:-x}" ] && [ "${first_bad:-x}" = "$f" ] && [ "${sm:-0}" -ge 1 ]; then
  echo "serial-proof-negctl $MODE CAUGHT first_mismatch=$f expected=$exp state_mismatches=$sm (exit $rc; table $T.tsv) $BOUNDARY"; exit 0
fi
echo "serial-proof-negctl $MODE MISSED first_mismatch=${f:-none} expected=${exp:-none} state_mismatches=${sm:-0} exit=$rc first_bad_row=${first_bad:-none} (table $T.tsv, $T.out, $T.err) $BOUNDARY"; exit 1
