#!/usr/bin/env bash
# rs local CI (owner ruling 2026-12-08, Actions disabled): lint.yml + test.yml + the N42 crate tests on an exact sha.
# usage: scripts/ci-local-rs.sh <full-sha>   log: /data/n42-build/ci-local/<sha>.log
# A merge approval refers to a log made by this script at a stated script sha (coordinator 2026-12-14); the log
# records the script's own git blob and sha256 on its first lines.
set -u
# Slot lock is enforced by the script itself (perf/RULES.md, coordinator 2026-12-18): a CI run does not start while
# any client's PERF/MEASURING slot is held, nor under another client's slot of any kind. Exit 75 = retry later.
SLOT=/data/n42-build/perf/SLOT.lock
if [ -d "$SLOT" ]; then
  slot_owner=$(sed -n 's/^owner=//p' "$SLOT/info" 2>/dev/null | head -1)
  slot_case=$(sed -n 's/^case=//p' "$SLOT/info" 2>/dev/null | head -1)
  if [ "$slot_owner" != rs ] || [[ "$slot_case" == PERF/MEASURING* ]]; then
    echo "ci-local-rs: SLOT.lock held by '${slot_owner:-unknown}' (${slot_case}); not starting (exit 75)" >&2
    exit 75
  fi
fi
SHA=$1
REPO=/home/n42/src/n42/n42-rs
WT=/data/n42-build/ci-wt-${SHA:0:9}
LOG=/data/n42-build/ci-local/$SHA.log
export CARGO_TARGET_DIR=/data/n42-build/target-ci-rs TMPDIR=/data/n42-build/tmp
C="flock /data/n42-build/audit-notes/.cargo-relaxed.lock nice -n 19 taskset -c 32-63"
exec > >(tee "$LOG") 2>&1
echo "rs local CI for $SHA, started $(date -u +%FT%TZ)"
echo "script $0 sha256 $(sha256sum "$0" | cut -d' ' -f1) git-blob $(git hash-object "$0")"
git -C $REPO worktree add --detach "$WT" "$SHA" >/dev/null 2>&1 || true
cd "$WT" || { echo "EXIT 90 (no worktree)"; exit 90; }
[ "$(git rev-parse HEAD)" = "$SHA" ] || { echo "EXIT 91 (HEAD mismatch)"; exit 91; }
[ -z "$(git status --porcelain)" ] || { echo "EXIT 92 (dirty worktree)"; exit 92; }
# Long non-slot job: re-check the slot lock before every step (RULES.md, coordinator 2026-12-18).
slot_free() {
  [ -d "$SLOT" ] || return 0
  local o c; o=$(sed -n 's/^owner=//p' "$SLOT/info" 2>/dev/null | head -1); c=$(sed -n 's/^case=//p' "$SLOT/info" 2>/dev/null | head -1)
  [ "$o" = rs ] && [[ "$c" != PERF/MEASURING* ]]
}
step() { local name=$1; shift
  slot_free || { echo "=== STEP $name not started: SLOT.lock taken ($(sed -n 's/^owner=//p' "$SLOT/info" 2>/dev/null | head -1)); EXIT 75 (retry after the slot)"; exit 75; }
  echo "=== STEP $name: $*"; local t=$SECONDS; "$@"; local rc=$?; echo "=== STEP $name rc=$rc ($((SECONDS-t)) s)"; [ $rc = 0 ] || { echo "EXIT $rc (step $name)"; exit $rc; }; }
step check      $C cargo check --workspace
step clippy     $C cargo clippy --workspace --lib --bins --examples
step clippy-n42 $C scripts/clippy-n42.sh
step n42-testing $C cargo test -p n42-testing -- --test-threads=1
step h2-crates  $C cargo test --release -p n42-bmt-core -p n42-twig-core -p n42-h2-primitives -p n42-h2-wire -p n42-h2-consensus -p n42-mobile-verify -p n42-h2-net -p n42-h2-execution
step h2-node    $C cargo test --release -p n42-h2-node --lib
# 2026-12-14 (coordinator): the workspace crates the steps above skip -- Profile-1 / cross-client vectors live here
# (engine-types, qmdb-*, tx-types, mobileverify, header, bin/n42, ...). Only packages present at this sha are passed.
WANT="n42 n42-engine-types n42-tx-types n42-tx-ingest n42-tx-queue n42-qmdb-state n42-qmdb-reth n42-header n42-h2-el-rpc n42-mobileverify n42-mobile-service n42-clique n42-clique-utils n42-primitives n42-env n42-consensus-core n42-deferred-reverts n42-sharded-output n42-core-layout n42-storage n42-engine-primitives consensus-client n42-fusaka reth-chainspec"
HAVE=$(cargo metadata --no-deps --format-version 1 2>/dev/null | python3 -c 'import json,sys; print(" ".join(p["name"] for p in json.load(sys.stdin)["packages"]))')
PK=(); for p in $WANT; do case " $HAVE " in *" $p "*) PK+=(-p "$p");; *) echo "(not in workspace at this sha: $p)";; esac; done
step n42-crates $C cargo test --no-fail-fast "${PK[@]}" --lib --tests
step h2-node-tests $C cargo test --release -p n42-h2-node --tests
echo "--- counts"
/usr/bin/grep -E "^test result:" "$LOG" | awk '{p+=$4; f+=$6; i+=$8} END {print "test results: passed", p, "failed", f, "ignored", i, "suites", NR}'
echo "EXIT 0 $(date -u +%FT%TZ)"
