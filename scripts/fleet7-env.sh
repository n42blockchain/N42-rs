#!/usr/bin/env bash
# Single source of truth for the all-Rust seven-node fleet.
#
# Every other script sources this file, and the launch arguments are built
# here rather than in the script that starts a node. That is gov5's lesson,
# paid for once already (scripts/qs/qs-env.sh): the Windows fleet declared its
# environment inside the deploy script, a rolling restart driven by a different
# script silently dropped one lever, and the whole transaction index went with
# it. A lever declared outside the thing that launches the process is a lever
# that gets dropped.
#
# One node is two processes: an `n42` execution layer and an `h2_validator`
# consensus member that drives it over the Engine API. gov5 runs both inside
# one process; the port count and the memory profile below are the price of
# that difference, and it is measured rather than assumed.

set -euo pipefail

REPO=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)

# ---------------------------------------------------------------- layout ----
# NOT /tmp. /tmp on this host is a 69 GB tmpfs, so a datadir there is resident
# memory — the opposite of what this fleet is for.
: "${F7_ROOT:=/data/blockchain/rust-fleet7}"
: "${F7_GENESIS:=$REPO/crates/chainspec/res/genesis/n42_fleet7.json}"
: "${F7_BIN:=$REPO/target/release}"

# Refuse to launch a validator binary older than the code it was built from.
#
# A round takes minutes and reports a number whatever it measured, so a stale
# binary is not an error that announces itself -- it is a result, filed against
# the wrong change. This session came within one command of measuring a reverted
# edit because the binary was built at 07:45 and the source reverted at 07:54.
# F7_SKIP_STALE_CHECK=1 for the rare case where that is deliberate.
f7_check_binary_fresh() {
  local bin=$F7_BIN/examples/h2_validator newest
  [[ ${F7_SKIP_STALE_CHECK:-0} == 1 ]] && return 0
  [[ -x $bin ]] || return 0
  # `src` and `examples` only. Test and bench sources do not go into this
  # binary, and counting them made the guard refuse a round because a *test*
  # had been edited after the build -- which cost eighty minutes of a
  # measurement that then reported "no completed runs".
  # Exactly the sources that go into *this* binary: the crate's `src` trees
  # and its own example file. Earlier versions counted the whole `tests` and
  # `examples` directories, so editing a test -- or a different example --
  # refused a round that would have been perfectly valid. Both cost a
  # measurement.
  newest=$(find "$REPO/crates/n42/h2-node/src" "$REPO/crates/n42/h2-net/src" "$REPO/crates/n42/h2-consensus/src" "$REPO/crates/n42/h2-execution/src" "$REPO/crates/n42/h2-el-rpc/src" "$REPO/crates/n42/h2-node/examples/h2_validator.rs" -name '*.rs' -newer "$bin" -print -quit 2>/dev/null)
  [[ -z $newest ]] && return 0
  echo "REFUSING: $bin is older than $newest" >&2
  echo "  A round would measure the previous build and report it as this one." >&2
  echo "  cargo build --release -p n42-h2-node --example h2_validator" >&2
  echo "  (F7_SKIP_STALE_CHECK=1 to run anyway)" >&2
  return 1
}
# How many members the fleet has. Seven is this file's own default and the
# shape the whole campaign was measured on; `scripts/fleet4-env.sh` sets four
# and nothing else about this file changes.
#
# It is not only a loop bound. The quorum, the core layout, the flood's core
# range and the validators' static mesh all follow it, so a script that writes
# `7` anywhere is a script that breaks silently at another size -- and "breaks
# silently" here means a leg that runs and reports a number.
: "${F7_NODES:=7}"

# Validators and execution layers are two numbers, and a fleet where they differ is
# a shared-execution fleet (docs/SHARED_EXECUTION_SCOPE.md): several validator keys on
# one execution layer, the way many Ethereum validator keys attach to one node.
#
#   F7_VALIDATORS  how many validator keys the chain names (default F7_NODES; F7_NODES
#                  keeps meaning "validators" for every script that reads it, and is set
#                  equal to F7_VALIDATORS here). The quorum, the mesh, the key and
#                  network-key files and the genesis check all follow it.
#   F7_EL_MAP      one execution-layer index per validator, comma separated:
#                  0,1,2,3,4,5,6 (today's layout, the default), 0,0,0,0,0,0,0 (one layer),
#                  0,0,1,1,2,2,3 (contiguous), 0,1,2,3,0,1,2 (interleaved). Indices must
#                  cover 0..E-1.
#   F7_ELS         E, derived: the number of execution layers. Ports, datadirs, CPU sets,
#                  the flood's RPC and ingest lists and the ingest shard are per layer.
#
# Unset, F7_VALIDATORS = F7_NODES and the map is the identity, and every value derived
# below is the one the one-to-one script computed. `F7_MAPPED` is 1 only when a map was
# given that is not the identity.
: "${F7_VALIDATORS:=$F7_NODES}"
F7_NODES=$F7_VALIDATORS
f7_parse_el_map() {
  local raw=${F7_EL_MAP:-} i e max=-1 seen=() ident=1
  F7_EL_OF=()
  if [[ -z $raw ]]; then
    for ((i = 0; i < F7_VALIDATORS; i++)); do F7_EL_OF+=("$i"); done
  else
    IFS=, read -r -a F7_EL_OF <<< "$raw"
  fi
  if ((${#F7_EL_OF[@]} != F7_VALIDATORS)); then
    echo "fleet7-env: F7_EL_MAP='$raw' names ${#F7_EL_OF[@]} validators, F7_VALIDATORS=$F7_VALIDATORS." >&2
    return 1
  fi
  for ((i = 0; i < F7_VALIDATORS; i++)); do
    e=${F7_EL_OF[$i]}
    [[ $e =~ ^[0-9]+$ ]] || { echo "fleet7-env: F7_EL_MAP entry '$e' is not an index." >&2; return 1; }
    ((e > max)) && max=$e
    seen[$e]=1
    ((e == i)) || ident=0
  done
  F7_ELS=$((max + 1))
  for ((e = 0; e < F7_ELS; e++)); do
    [[ -n ${seen[$e]:-} ]] || { echo "fleet7-env: F7_EL_MAP leaves execution layer $e without a validator." >&2; return 1; }
  done
  # The first validator of each layer: its node directory holds the layer's datadir and
  # log, and it is the key that carries the layer's transaction gossip (--el-rpc).
  F7_EL_FIRST=()
  for ((i = F7_VALIDATORS - 1; i >= 0; i--)); do F7_EL_FIRST[${F7_EL_OF[$i]}]=$i; done
  F7_MAPPED=$((1 - ident))
  # The imports of one block per layer are only one if the layer dedupes them; a
  # layer shared by several keys without the switch executes the block once per key.
  F7_SHARED=0
  ((F7_ELS < F7_VALIDATORS)) && F7_SHARED=1
  return 0
}
f7_parse_el_map || { return 1 2>/dev/null || exit 1; }
export F7_VALIDATORS F7_NODES F7_ELS F7_MAPPED F7_SHARED
# F7_EL_MAP is exported only when given, so scripts that read it see what the caller said.
[[ -n ${F7_EL_MAP:-} ]] && export F7_EL_MAP
# f7_el_of <validator> -- its execution layer.
f7_el_of() { echo "${F7_EL_OF[$1]}"; }
# f7_is_first <validator> -- succeeds for the first key of its layer.
f7_is_first() { ((F7_EL_FIRST[${F7_EL_OF[$1]}] == $1)); }
# The seed is deliberately NOT per fleet. `h2_keygen` derives validator `i`
# from `keccak256("<seed>-<i>")`, the index alone, so node `i` holds the same
# BLS key in every fleet derived from this seed and a four-node genesis is the
# seven-node one's validator list truncated (scripts/fleet-genesis.py).
: "${F7_SEED:=n42-fleet7-validator}"

# f7_quorum -- votes a QC needs: n - f, with f = (n - 1) / 3.
#
# The same arithmetic as `ValidatorSet::quorum_size`
# (crates/n42/h2-consensus/src/validator/set.rs) and
# `HotStuffGenesisConfig::fault_tolerance`. Seven nodes need five, four need
# three. The leader's own vote is one of them, so what a leader waits for is
# the (quorum - 1)th fastest FOLLOWER: the 4th of 6 at seven nodes, the 2nd of
# 3 at four. Every tool that reads a gating rank gets it from here.
f7_quorum() { echo $(( F7_NODES - (F7_NODES - 1) / 3 )); }

# ------------------------------------------------------------------ ports ---
# All below 32768, so none of them can be claimed by an outbound connection
# from another process: net.ipv4.ip_local_port_range starts at 32768 here, and
# the gov5 fleet lost a node on two consecutive starts to exactly that.
: "${F7_AUTH_BASE:=8600}"    # Engine API (auth), one per node
: "${F7_HTTP_BASE:=8700}"    # public JSON-RPC
: "${F7_INGEST_BASE:=8900}"  # binary transaction ingest, loopback only
: "${F7_PAYLOAD_BASE:=8950}" # raw payload channel to the validator, loopback only
: "${F7_DEVP2P_BASE:=8800}"  # bound but unused; devp2p is off, see below
: "${F7_P2P_BASE:=19000}"    # consensus libp2p
: "${F7_MOBILE_BASE:=21000}" # mobile_* endpoint, off unless F7_MOBILE=1

# ------------------------------------------------------ trusting ingest ---
# N42_INGEST_VERIFY=leader|shard takes a frame's word for a sender: the node
# refuses to start on either unless N42_BENCH_UNSAFE=1 acknowledges it. The
# launcher does not supply the ack: the leg line that picks the mode gives it
# too, so no run turns a trusting mode on without saying so.
case "${N42_INGEST_VERIFY:-}" in
  [Ll][Ee][Aa][Dd][Ee][Rr] | [Ss][Hh][Aa][Rr][Dd])
    if [[ ${N42_BENCH_UNSAFE:-} != 1 ]]; then
      echo "fleet7-env: N42_INGEST_VERIFY=$N42_INGEST_VERIFY; such a leg must also set N42_BENCH_UNSAFE=1." >&2
      return 1 2>/dev/null || exit 1
    fi ;;
esac
# Frame gateways (N42_FRAME_GATEWAYS) admit 0x50 transactions on the bench
# gateway's attestation, whose secret derives from a public seed, and the
# direct ingest (N42_TX_INGEST_DIRECT) queues frames past the pool's checks:
# the node refuses either without the ack too, and such a leg passes it on its
# own line.
if [[ -n ${N42_FRAME_GATEWAYS+set} && ${N42_BENCH_UNSAFE:-} != 1 ]]; then
  echo "fleet7-env: N42_FRAME_GATEWAYS is set; a gateway leg must also set N42_BENCH_UNSAFE=1." >&2
  return 1 2>/dev/null || exit 1
fi
case "${N42_TX_INGEST_DIRECT:-}" in
  [Tt][Rr][Uu][Ee] | [Oo][Nn] | [Yy][Ee][Ss] | 1)
    if [[ ${N42_BENCH_UNSAFE:-} != 1 ]]; then
      echo "fleet7-env: N42_TX_INGEST_DIRECT is on; such a leg must also set N42_BENCH_UNSAFE=1." >&2
      return 1 2>/dev/null || exit 1
    fi ;;
esac

# ------------------------------------------------------------------- load ---
# Transactions per second the fleet is offered, 0 for none. A fleet measured on
# empty blocks says nothing about the costs that scale with transactions, and on
# gov5's fleet that is where the dominant one lived: with the tx-lookup tail
# tier off, every transaction wrote a random-key row into MDBX and
# `mdbx_txn_commit` went from 0.5 ms to 1.9 s a block at 22.8k txs
# (their docs/QS_TPS_BENCHMARK.md).
#
# One sender per funded account, because one key is one nonce sequence and two
# senders sharing a key race it. These are hardhat's well-known development
# accounts, the ones this genesis alloc funds; tests/e2e.sh already uses the
# first. Development keys, on a chain that exists for an afternoon.
: "${F7_TXGEN_RATE:=0}"
: "${F7_TXGEN_SENDERS:=4}"
F7_DEV_KEYS=(
  0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80
  0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d
  0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a
  0x7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6
  0x47e179ec197488593b187f80a00eb0da91f1b9d0b13f8733639f19c30a34926a
  0x8b3a350cf5c34c9194ca85829a2df0ec3153be0318b5e2d3348e872092edffba
)

# f7_start_load <seconds> -- one sender per account, each pointed at a
# different member's RPC so no single node is both the only entry point and a
# proposer.
f7_start_load() {
  local secs=$1 i key rate chain
  [[ ${F7_TXGEN_RATE:-0} == 0 ]] && return 0
  chain=$(python3 -c "import json,sys;print(json.load(open(sys.argv[1]))['config']['chainId'])" "$F7_GENESIS")
  rate=$(python3 -c "import sys;print(float(sys.argv[1])/int(sys.argv[2]))" "$F7_TXGEN_RATE" "$F7_TXGEN_SENDERS")
  for ((i = 0; i < F7_TXGEN_SENDERS && i < ${#F7_DEV_KEYS[@]}; i++)); do
    key=${F7_DEV_KEYS[$i]}
    setsid "$F7_BIN/examples/send_tx" \
      --rpc "http://127.0.0.1:$((F7_HTTP_BASE + i % F7_ELS))" \
      --key "$key" --to 0x23618e81E3f5cdF7f54C3d65f7FBc0aBf5B21E8f \
      --chain-id "$chain" --rate "$rate" --seconds "$secs" --quiet \
      > "$F7_ROOT/txgen-$i.log" 2>&1 < /dev/null &
  done
  echo "load: $F7_TXGEN_RATE tx/s offered by $F7_TXGEN_SENDERS senders for ${secs}s"
}

# f7_txcount <lo> <hi> -- transactions sealed in (lo, hi], read from node 0.
f7_txcount() {
  python3 -c '
import json, sys, urllib.request
port, lo, hi = int(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3])
def call(method, params):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    req = urllib.request.Request(f"http://127.0.0.1:{port}", body, {"content-type": "application/json"})
    return json.load(urllib.request.urlopen(req, timeout=5)).get("result")
total = 0
for n in range(lo + 1, hi + 1):
    b = call("eth_getBlockByNumber", [hex(n), False])
    total += len(b["transactions"]) if b else 0
print(total)
' "$((F7_HTTP_BASE))" "$1" "$2" 2>/dev/null || echo 0
}

# ------------------------------------------------------------ cpu binding ---
# The one lever that resizes every thread pool at once. tokio, rayon and reth
# all size themselves from `available_parallelism`, which on Linux reads the
# CPU affinity mask -- so pinning a node to N cores caps its worker threads,
# its rayon pool, and reth's prewarming and proof workers, without a flag for
# each. Unpinned on this 256-core host, a single node asks for hundreds of
# threads and seven of them ask for thousands.
# gov5 sizes GOMAXPROCS per node as nproc/7 and notes that raising it
# oversubscribes, because the critical path is largely serial -- a total CPU
# reading well under 100% is normal and is NOT evidence of spare throughput.
: "${F7_CORES_PER_NODE:=$([[ ${F7_PROFILE:-lean} == bench ]] && echo 32 || echo 8)}"
: "${F7_CORE_OFFSET:=0}"
: "${F7_PIN:=1}"

# ------------------------------------------------------------- allocator ----
# The execution layer is built with jemalloc, and jemalloc's defaults are sized
# for one big process on a big machine: an arena per few cores, each holding its
# own cache of dirty pages, and transparent huge pages on top, which round every
# one of those caches up to two megabytes. Seven nodes on one host pay that
# seven times over for memory none of them is using. Measured on this fleet, the
# execution layer's resident set was 288 MB of anonymous memory of which 258 MB
# was huge pages.
#
# `abort_conf:true` is deliberate: a typo in this string is otherwise ignored in
# silence, and a lever that quietly does nothing is worse than no lever. It
# earned its place immediately -- the obvious name for this variable,
# `_RJEM_MALLOC_CONF`, is the one tikv-jemallocator uses when it keeps the
# `_rjem_` prefix, and this binary does not. Setting that name changed nothing
# and said nothing. `MALLOC_CONF` is the one this build reads.
#
# `oversize_threshold:0` turns off jemalloc's huge arena, which purges every free of 8 MiB or more
# at once: loop167's leader spent 24% of its build thread and 25% of its engine thread in that
# madvise, and the next block faulted the same pages back in. Without it (loop170-171, six legs
# each) the round is 23.2M transactions and the leader's build 383 ms; with it 24.7M and 298-306,
# and the decay settings above are what keeps the freed pages from piling up (loop171 A1 against
# A2: 4-5 GB of the box free against 17-43).
: "${F7_JEMALLOC:=abort_conf:true,narenas:2,dirty_decay_ms:2000,muzzy_decay_ms:0,background_thread:true,oversize_threshold:0,thp:never}"

# ----------------------------------------------------------- bench tier -----
# The `bench` profile is `lean` plus the four settings gov5 found decide the
# number (their docs/QS_TPS_BENCHMARK.md). Three of them were missing from a
# fresh rig on their side, and get any of them wrong and the round measures the
# harness instead of the chain.
#
# 1. Gas ceiling. The genesis says 30M; a throughput tier needs far more, and
#    reth takes it as --builder.gaslimit.
# 2. The gossip size cap, which presents as a gas cap: N42_MAX_GOSSIP_MB, set
#    by fleet7-bench.sh, because 1 MiB holds a block to ~8,500 transfers no
#    matter what the gas ceiling says.
# 3. Pool depth. The default cannot hold one block of this tier, so the builder
#    fills a block by draining and waiting -- 100% occupancy, long block time,
#    low CPU. Bigger is not better either: the pool's own work grows with depth,
#    so this is roughly two to four blocks' worth.
# 4. The sender cache. Recovering a sender is ~50 us of secp256k1 and it is the
#    largest import component whenever the followers' pools do not already hold
#    the block's transactions. reth's levers are --engine.sender-recovery-cache
#    and --engine.txpool-prewarming.
# Worker counts, as an array so a round can set them once. The lean tier keeps
# the frugal values; the bench tier takes upstream's defaults by omitting the
# flags entirely, which is what `F7_EL_WORKERS=()` means.
if [[ ${F7_PROFILE:-lean} == bench ]]; then
  : "${F7_WORKERS:=default}"
else
  : "${F7_WORKERS:=2}"
fi
if [[ $F7_WORKERS == default ]]; then
  F7_EL_WORKERS=()
else
  F7_EL_WORKERS=(
    --engine.storage-worker-count "$F7_WORKERS"
    --engine.account-worker-count "$F7_WORKERS"
    --engine.prewarming-threads "$F7_WORKERS"
  )
fi

: "${F7_BENCH_GASCEIL:=480000000}"
: "${F7_BENCH_POOL_SLOTS:=120000}"
: "${F7_BENCH_POOL_MB:=512}"

# --------------------------------------------------------------- profile ----
# `baseline` runs the stock defaults, so the cost of every lever in `lean` can
# be quoted against a number measured on this host rather than guessed. It has
# to be stock all the way down, allocator included, or the comparison quietly
# credits one lever with another's saving.
: "${F7_PROFILE:=lean}"
[[ $F7_PROFILE == lean ]] && export MALLOC_CONF="$F7_JEMALLOC"
# Every other profile: return freed pages after 1 s instead of jemalloc's
# 10 s. At this tier a node churns 100-200 MB/s per block and held about a
# gigabyte of dead pages while the box's page cache -- what the importers
# read their state through -- was down to 9 GB. Bookended (jemA1/jemB/jemA2,
# the variable verified in the EL's environ): followers 4.20 / 3.98 / 4.32
# us/tx on full blocks, windows 2-3 130k/125k, 136k/136k, 119k/125k.
: "${F7_JEMALLOC_DECAY:=dirty_decay_ms:2000,muzzy_decay_ms:0,background_thread:true,oversize_threshold:0}"
[[ $F7_PROFILE == lean ]] || export MALLOC_CONF="${MALLOC_CONF:-$F7_JEMALLOC_DECAY}"

# Log level. The validator's own logs are the fleet's only progress record, so
# they stay at info; debug costs real write bandwidth at seven nodes.
# `Not publishing a message that has already been published` is gossipsub
# telling us the duplicate suppression worked, once per duplicate, at WARN. On
# a seven-node mesh that is several lines a block and says nothing. Everything
# else stays visible on purpose -- `libp2p_request_response`'s "Dropping inbound
# stream because we are at capacity" is how a request storm announces itself,
# and silencing it would have hidden the one this fleet found.
: "${F7_LOG_EL:=info}"
: "${F7_LOG_V:=info,libp2p_gossipsub=error}"
: "${F7_MOBILE:=0}"

# --------------------------------------------------------- network identity -
# Fixed libp2p identities, so the fleet can be wired with a static mesh and a
# restarted node comes back as itself. Not secrets: loopback host identities,
# the same shape gov5 uses (a hex secp256k1 secret in the datadir).
F7_NETKEYS=(
  "$(printf '11%.0s' {1..32})" "$(printf '22%.0s' {1..32})"
  "$(printf '33%.0s' {1..32})" "$(printf '44%.0s' {1..32})"
  "$(printf '55%.0s' {1..32})" "$(printf '66%.0s' {1..32})"
  "$(printf '77%.0s' {1..32})"
)
# A fleet larger than the seven gov5 keys (the many-key shared-execution legs,
# docs/E1_MANY_KEYS.md: 21 and 99 validators) takes derived keys for the rest:
# key i >= 7 is sha256("n42-fleet7-netkey-<i>") as hex, a valid secp256k1 secret
# with overwhelming probability (a 256-bit value below the group order). The
# first seven are untouched, so a fleet of seven plans exactly as before.
for ((f7_k = ${#F7_NETKEYS[@]}; f7_k < F7_NODES; f7_k++)); do
  F7_NETKEYS+=("$(printf 'n42-fleet7-netkey-%d' "$f7_k" | sha256sum | cut -d' ' -f1)")
done
unset f7_k

# f7_peer_id <index> -- the peer id that node's fixed network key yields.
f7_peer_id() { "$F7_BIN/examples/h2_keygen" --libp2p-peer-id "${F7_NETKEYS[$1]}"; }

f7_node_dir() { echo "$F7_ROOT/node$1"; }
# The execution layer's directory: the node directory of its first validator.
f7_el_dir() { f7_node_dir "${F7_EL_FIRST[$1]}"; }

# The chain the running fleet was started on.
#
# `hotstuff` lives in the genesis `config`, which the genesis header does not
# cover, so a fleet whose committee pool or epoch length was edited under it
# keeps the same genesis hash and the same fork digest: the members still meet
# on the wire and still gossip. They diverge only at the committee-evidence
# link, where a restarted member computes a different `parentBeaconRoot` for
# every block and its execution layer rejects the chain from the first header
# on. That is a correct rejection and a completely opaque one -- observed here
# as `parent beacon root ... is not the parent's committee evidence` on a node
# rolled after the genesis had been edited mid-run. Recording the file at `up`
# and refusing to roll against a different one turns it into a sentence.
f7_genesis_fingerprint() { sha256sum "$F7_GENESIS" | cut -d' ' -f1; }

# f7_genesis_depth -- the chain's deferredExecutionDepth (docs/DEFERRED_DEPTH_2_DESIGN.md):
# 1 when absent, "-" when the chain does not defer execution at all.
f7_genesis_depth() {
  python3 -c "
import json, sys
config = json.load(open(sys.argv[1])).get('config', {})
print(config.get('deferredExecutionDepth', 1) if 'deferredExecutionTime' in config else '-')" "$F7_GENESIS"
}

# f7_genesis_validator_count -- validators the chain names, or 0.
f7_genesis_validator_count() {
  python3 -c "
import json, sys
try:
    print(len(json.load(open(sys.argv[1]))['config']['hotstuff']['validators']))
except Exception:
    print(0)" "$F7_GENESIS"
}

# f7_check_validator_count -- the fleet's size must be the chain's.
#
# A genesis with more validators than the fleet has members is the quiet
# failure of this whole switch: the absent members never vote, the quorum the
# present ones compute from the list is `n - (n-1)/3` of the LIST, and with
# four of seven running that is five votes from four nodes. The chain proposes
# and never commits, and no log line says "the genesis names seven". Fewer
# validators than members is the other direction -- the extra nodes have no
# index to run at -- and h2_validator refuses that one itself.
f7_check_validator_count() {
  local declared
  declared=$(f7_genesis_validator_count)
  ((declared == F7_NODES)) && return 0
  echo "fleet7-env: $F7_GENESIS names $declared validators, but F7_NODES=$F7_NODES." >&2
  if ((declared > F7_NODES)); then
    echo "            The $((declared - F7_NODES)) absent members never vote, so a quorum of" >&2
    echo "            $(( declared - (declared - 1) / 3 )) can never form: the chain would propose and never commit." >&2
  fi
  echo "            Point F7_GENESIS at the ${F7_NODES}-validator file" >&2
  echo "            (scripts/fleet-genesis.py --nodes $F7_NODES writes it)." >&2
  return 1
}

f7_record_genesis() { f7_genesis_fingerprint > "$F7_ROOT/genesis.sha256"; }

f7_check_genesis() {
  local recorded
  [[ -r $F7_ROOT/genesis.sha256 ]] || return 0
  recorded=$(cat "$F7_ROOT/genesis.sha256")
  [[ $recorded == "$(f7_genesis_fingerprint)" ]] && return 0
  echo "$F7_GENESIS has changed since this fleet was started." >&2
  echo "Restarting one member against it would put a node on different consensus" >&2
  echo "parameters than its peers; it would connect, and reject every block." >&2
  echo "Run 'fleet7.sh up --fresh' to move the whole fleet instead." >&2
  return 1
}

# --------------------------------------------------------------- validators -
# Derived, not drawn: the same seed reproduces the set in the genesis, so the
# fleet can be rebuilt from this file and the chain spec alone. Dev only.
f7_place_keys() {
  local i=$1 d
  d=$(f7_node_dir "$i")
  mkdir -p "$d/consensus"
  f7_is_first "$i" && mkdir -p "$d/el"
  [[ -f $F7_ROOT/keys/validator-$i.key ]] || {
    mkdir -p "$F7_ROOT/keys"
    "$F7_BIN/examples/h2_keygen" --count "$F7_NODES" --seed "$F7_SEED" \
      --out-dir "$F7_ROOT/keys" > /dev/null
  }
  ( umask 077; printf '%s' "${F7_NETKEYS[$i]}" > "$d/consensus/network-key" )
}

# f7_bls_key <index> -- the validator's derived BLS secret, as the launch line
# carries it.
#
# `f7_place_keys` has always run before a node is launched, so the file is
# there; `fleet7.sh print` builds the same arguments without touching the root,
# and a `cat` of a file that does not exist would abort it under `set -e`. The
# placeholder keeps `print` usable on a root that has never been started while
# still being obviously not a key.
f7_bls_key() {
  local f=$F7_ROOT/keys/validator-$1.key
  if [[ -r $f ]]; then cat "$f"; else echo "<$f not generated yet>"; fi
}

# ------------------------------------------------------------ launch args ---
# f7_el_args <el index> -> fills F7_EL_ARGS[]   (the layer's index; the validator's
# index when every validator has a layer of its own)
f7_el_args() {
  local i=$1 d
  d=$(f7_el_dir "$i")
  F7_EL_ARGS=(
    node
    --chain "$F7_GENESIS"
    --datadir "$d/el"
    --authrpc.addr 127.0.0.1 --authrpc.port "$((F7_AUTH_BASE + i))"
    --authrpc.jwtsecret "$F7_ROOT/jwt.hex"
    --http --http.addr 127.0.0.1 --http.port "$((F7_HTTP_BASE + i))"
    --http.api eth,net,web3,txpool
    --ipcdisable
    --port "$((F7_DEVP2P_BASE + i))"

    # devp2p is off entirely, not merely undiscovered. Every block this node
    # will ever see arrives over the Engine API from its own validator, which
    # got it from the consensus gossip; a devp2p mesh between the seven would
    # carry the same blocks a second time and, worse, offer reth a backfill
    # path -- and backfill computes Merkle-Patricia roots in its own stage,
    # which on a QMDB chain rejects every header (see qmdb-reth/src/strategy.rs).
    --disable-discovery --no-persist-peers
    --max-inbound-peers 0 --max-outbound-peers 0 --disable-tx-gossip

    # reth writes a debug-level log file by default, 200 MB x 5 per node. At
    # seven nodes that is the largest single writer on the box and none of it
    # is chain data.
    --log.file.max-files 0
    --color never
  )

  if [[ $F7_PROFILE == lean || $F7_PROFILE == bench ]]; then
    F7_EL_ARGS+=(
      # Memory. The defaults are sized for a mainnet archive node on a
      # dedicated host; each of these is per node, so the figure to read is
      # seven times what it says.
      # F7_CROSS_BLOCK_CACHE_MB overrides it for a round: at the 163,000-
      # transaction tier with 2,000,000 recipients the accounts a block reads
      # do not fit in 128 MB, and a follower's execution reads them from the
      # state provider instead of the cache.
      --engine.cross-block-cache-size "${F7_CROSS_BLOCK_CACHE_MB:-128}"   # default 4096 MB

      # Worker counts, which are a memory setting in the lean tier and a
      # throughput setting in the bench tier -- the same three numbers, read
      # two different ways, and they were left at the memory reading when the
      # goal changed. Upstream defaults them to the node's parallelism (and
      # twice that for storage workers), which `taskset` makes 32 per node
      # here; pinning them to 2 caps the work that recovers senders and warms
      # state at a sixteenth of the cores the node is given.
      #
      # It matters at ingress rather than at import: 62-68 ms to add a
      # 22,857-transaction block cannot contain 1.14 s of serial secp256k1, so
      # recovery is already being paid when transactions enter the pool and
      # carried to import by the sender cache. Two threads is about 40,000
      # recoveries a second against an ingress of roughly 22,000 -- close
      # enough that oversupply may be where it first binds, which is a
      # hypothesis and not yet a measurement.
      "${F7_EL_WORKERS[@]}"

      # The RPC caches serve queries this fleet does not make.
      --rpc-cache.max-receipts "${F7_RPC_CACHE_RECEIPTS:-4}"
      --rpc-cache.max-headers 128
      --rpc-cache.max-cached-tx-hashes 2000
      --rpc-cache.max-concurrent-db-requests 32
      --rpc.max-tracing-requests 4
      --rpc.disable-metrics

      --txpool.disable-blobs-support
      --txpool.disable-transactions-backup

      # Address space, not resident memory -- but seven 8 TB maps is a lot of
      # page-table bookkeeping for a chain that will not reach one.
      --db.max-size 32GB
      --db.rocksdb-block-cache-size 64MB
      --db.balstore-cache-size 4
      --db.disable-metrics
    )
  fi

  # Values that differ by profile are emitted here, once. clap refuses a
  # repeated argument outright, so a `bench` block that merely appended its own
  # pool sizing on top of `lean`'s did not override it -- the node would not
  # start at all. That is at least loud; the same shape of mistake against a
  # last-wins parser would have quietly benchmarked the lean pool and reported
  # the result as the tier's.
  local pool_slots=2000 pool_mb=4 account_slots=16 validation_tasks=0 cache_blocks=64
  # The lean caps are sized for a fleet whose only client is its own validator.
  # A round has sixty-four flood threads plus a measurement polling every node,
  # and a node answers the overflow with HTTP 429 -- which killed a round
  # outright when the measurement treated that as fatal.
  local rpc_connections=32 blocking_io=8
  if [[ $F7_PROFILE == bench ]]; then
    pool_slots=$F7_BENCH_POOL_SLOTS
    pool_mb=$F7_BENCH_POOL_MB
    # One sender may have a whole window's worth of transactions in flight.
    account_slots=4096
    validation_tasks=${F7_VALIDATION_TASKS:-4}
    # A block of this tier is worth more than the lean cache holds, and the
    # measurement reads every block back.
    # F7_RPC_CACHE_BLOCKS / F7_RPC_CACHE_RECEIPTS override the RPC caches for
    # a round. reth's eth cache subscribes to canonical notifications and
    # keeps the last N blocks with their decoded transactions -- ~130 MB a
    # full block here -- whether or not anyone asks for them; at 256 that
    # was most of a follower's 8 GB during a flood (round 33 addendum 9).
    # 256 held 4-8 GB of decoded blocks per node; at 4 (rpcA1/rpcB/rpcA2:
    # 159k/119k/114k, 196k/192k/191k, 155k/119k/119k) the fleet's page cache
    # grew through the flood instead of collapsing and no block was ever
    # full. Four is what the bench's own RPC reads need.
    cache_blocks=${F7_RPC_CACHE_BLOCKS:-4}
    rpc_connections=512
    blocking_io=128
  fi
  F7_EL_ARGS+=(
    # The pool holds what one validator submits, not what a public mempool
    # receives -- until the bench tier, where it holds two to four blocks.
    --txpool.pending-max-count "$pool_slots" --txpool.pending-max-size "$pool_mb"
    --txpool.basefee-max-count "$pool_slots" --txpool.basefee-max-size "$pool_mb"
    --txpool.queued-max-count "$pool_slots"  --txpool.queued-max-size "$pool_mb"
    --txpool.max-account-slots "$account_slots"
    --txpool.additional-validation-tasks "$validation_tasks"
    --rpc-cache.max-blocks "$cache_blocks"
    --rpc.max-connections "$rpc_connections"
    --rpc.max-blocking-io-requests "$blocking_io"
  )

  # One lever at a time, opt-in, so a tier change is never confounded with the
  # thing a round is measuring. reth's own note on this one: "useful on chains
  # with short block times where persistence I/O can interfere with block
  # building latency" -- which is this tier exactly, and the leader's
  # commit-to-publish interval is the largest term left in the cycle.
  [[ ${F7_SUPPRESS_PERSISTENCE:-0} == 1 ]] && F7_EL_ARGS+=(--engine.suppress-persistence-during-build)

  if [[ $F7_PROFILE == bench ]]; then
    F7_EL_ARGS+=(
      --builder.gaslimit "$F7_BENCH_GASCEIL"
      # reth caps the fee of a transaction accepted over RPC at 1 ETH. That is
      # a rail for humans, and a load generator walks straight into it: this
      # tier's price has to be high enough that the base fee cannot climb past
      # it inside a window, and 21,000 gas at 100,000 gwei is 2.1 ETH a
      # transfer. Without this the whole round is refused during funding, and
      # what it looks like is a chain that will not accept transactions.
      --rpc.txfeecap 0
      # Sender recovery is the largest import component when the followers'
      # pools are cold, which sharded supply guarantees.
      # `F7_NO_SENDER_CACHE=1` drops it, which is the A/B that says whether the
      # cache carries a sender from pool admission to block import at all. gov5
      # measured their equivalent at exactly 0% under warm pools, because the
      # hint pass reads the sender off the pooled transaction object and never
      # reaches the cache.
      $( [[ ${F7_NO_SENDER_CACHE:-0} == 1 ]] || echo --engine.sender-recovery-cache )
      $( [[ ${F7_NO_TXPOOL_PREWARM:-0} == 1 ]] || echo --engine.txpool-prewarming )
      # Block prewarming off by default here. reth's prewarmer executes the
      # block's transactions on the worker pool ahead of the serial loop to
      # warm the state cache; at 163,000 transfers a block that is the same
      # work twice against the same cache, and the serial loop measured
      # faster without it (execution 584 -> 365-500 ms; windows 17/16 ->
      # 18/18 blocks). Pool-side prewarming stays: without it, 15/15.
      # F7_PREWARM=1 puts it back for a comparison.
      $( [[ ${F7_PREWARM:-0} == 1 ]] || echo --engine.disable-prewarming )
      # Persist every eight blocks rather than every two. reth's engine loop
      # stops taking messages while a persistence batch hands off, and at
      # 163,000 transactions a block a batch is ~365 ms; four times fewer of
      # them measured as a block cycle median of 1.60-1.65 s -> 1.37-1.44 s
      # (three rounds, thresholds 8 and 20 alike). The buffer target must not
      # exceed the threshold. Memory: eight executed blocks held in memory.
      --engine.persistence-threshold "${F7_PERSIST_THRESHOLD:-8}"
      --engine.memory-block-buffer-target "${F7_BLOCK_BUFFER_TARGET:-6}"
      # reth stops draining engine messages while a persistence cycle runs and more than this
      # many blocks beyond the buffer target await it (default 16). A cycle here writes ~150k
      # hashed accounts a block to MDBX and takes seconds; the leader's own-block newPayload and
      # the commit forkchoice then waited 8-10 s (loop146-147, a stall and a TC at a tenure
      # change every other leg). Raised so the engine never stalls on persistence; the blocks
      # wait in memory instead.
      --engine.persistence-backpressure-threshold "${F7_PERSIST_BACKPRESSURE:-1024}"
      # F7_EL_EXTRA: any further execution-layer flags, for a single-variable
      # round (e.g. --engine.disable-prewarming). Word-split on purpose.
      ${F7_EL_EXTRA:-}
      # F7_METRICS_BASE=<port>: Prometheus metrics on 127.0.0.1:<port + i>, for
      # a diagnostic round; reth's transaction_wait / transaction_execution
      # histograms and the state provider's per-call latencies live there.
      ${F7_METRICS_BASE:+--metrics 127.0.0.1:$((F7_METRICS_BASE + i))}
    )
  fi

  # No flag twice. clap refuses a repeated argument, so a profile that appends
  # its own value on top of another profile's does not override it -- the node
  # simply does not start, and the round dies after the fleet has been wiped and
  # relaunched. That has cost two rounds here; catching it while the array is
  # being built costs nothing and says which flag.
  local repeated
  repeated=$(printf '%s\n' "${F7_EL_ARGS[@]}" | grep '^--' | sort | uniq -d | tr '\n' ' ')
  if [[ -n ${repeated// /} ]]; then
    echo "fleet7-env: profile $F7_PROFILE builds duplicate execution-layer flags: $repeated" >&2
    echo "            each is set in more than one profile block; emit it once." >&2
    return 1
  fi
}

# f7_trace_of <validator> -- the value N42_H2_TRACE_MSGS gets for that validator: "1" when
# F7_TRACE_VALIDATOR (comma list of indices) names it, "0" when the list is set and does not, and
# whatever the caller's environment says when the list is unset.
f7_trace_of() {
  if [[ -z ${F7_TRACE_VALIDATOR:-} ]]; then echo "${N42_H2_TRACE_MSGS:-}"; return 0; fi
  [[ ",$F7_TRACE_VALIDATOR," == *",$1,"* ]] && echo 1 || echo 0
}

# f7_validator_args <index> -> fills F7_V_ARGS[]
f7_validator_args() {
  local i=$1 j d e
  d=$(f7_node_dir "$i")
  e=${F7_EL_OF[$i]}
  F7_V_ARGS=(
    --chain "$F7_GENESIS"
    --index "$i"
    --bls-key "$(f7_bls_key "$i")"
    --el "http://127.0.0.1:$((F7_AUTH_BASE + e))"
    --jwt "$F7_ROOT/jwt.hex"
    --listen "/ip4/127.0.0.1/tcp/$((F7_P2P_BASE + i))"
    --datadir "$d/consensus"
    --propose
  )
  # `--el-rpc` turns on transaction gossip in both directions: this node
  # publishes what its pool admitted, and hands what the fleet publishes to
  # `eth_sendRawTransaction`. F7_NO_TX_GOSSIP=1 leaves it off, which is a
  # diagnostic rather than a tier -- the flood already submits to all seven
  # RPCs, so in a bench round the gossip carries nothing the pools do not
  # already have, and dropping it isolates what the forwarding costs. On a real
  # fleet it is how a transaction reaches the nodes it was not sent to.
  # On a layer shared by several keys only the first carries the gossip: the others
  # would gossip the same pool and hand the same gossiped transactions to it again.
  [[ ${F7_NO_TX_GOSSIP:-0} == 1 ]] || ! f7_is_first "$i" || F7_V_ARGS+=(--el-rpc "http://127.0.0.1:$((F7_HTTP_BASE + e))")
  # F7_INGEST_FORWARD=1: what the fleet gossips reaches the pool through the
  # binary ingest rather than through eth_sendRawTransaction, which is worth
  # an order of magnitude to a leader whose pool has to refill every block
  # (a leader with a tenure). Opt-in, not implied by F7_INGEST: it is a
  # variable of its own, and a validator binary built before the flag existed
  # refuses to start with it.
  [[ ${F7_INGEST_FORWARD:-0} == 1 && -n ${F7_INGEST:-} ]] && f7_is_first "$i" && F7_V_ARGS+=(--el-ingest "127.0.0.1:$((F7_INGEST_BASE + e))")
  [[ $F7_PROFILE == lean ]] && F7_V_ARGS+=(--worker-threads 2)
  # A throughput round is not trying to honour a block interval, it is trying to
  # find the ceiling, so the bench tier paces in milliseconds and overrides the
  # chain's period -- gov5's `--block-interval-ms`, by the same name. Under a
  # second the chain's timestamps leave the wall clock; that is a benchmark
  # property and never a fleet one.
  [[ -n ${F7_BLOCK_INTERVAL_MS:-} ]] && F7_V_ARGS+=(--block-interval-ms "$F7_BLOCK_INTERVAL_MS")
  # F7_STRAGGLER_GRACE_MS: a leader waits up to this long, after a view is decided,
  # for the votes of the validators outside the quorum (round 43: the followers
  # outside the quorum fall behind at a fast pacing and every tenure handover stalls).
  [[ -n ${F7_STRAGGLER_GRACE_MS:-} ]] && F7_V_ARGS+=(--straggler-grace-ms "$F7_STRAGGLER_GRACE_MS")
  # The view timeout has to move with the pacing. gov5's chains pair a 3,000 ms
  # period with a 6,000 ms baseTimeout -- twice the interval. Overriding the
  # pacing to 250 ms and leaving the timeout at the genesis value makes it
  # twenty-four times the interval, so a view where the leader does not propose
  # costs twenty-four block-times. Measured at 250 ms: 61 timeouts across seven
  # nodes in a round of 164 blocks, about 6% of views, each 6 s.
  [[ -n ${F7_VIEW_TIMEOUT_MS:-} ]] && F7_V_ARGS+=(--timeout-ms "$F7_VIEW_TIMEOUT_MS")
  # The leader hands its body to every member directly as well as publishing it.
  # Measured motivation: a body arrives in 30 ms at the median and 1.1 s at the
  # p90, and the p90 is the mesh queueing rather than the bytes.
  # All members of one build: the pushed form changed on 2026-12-26.
  [[ ${F7_DIRECT_PUSH:-0} == 1 ]] && F7_V_ARGS+=(--direct-block-push)
  [[ $F7_MOBILE == 1 ]] && F7_V_ARGS+=(--mobile "127.0.0.1:$((F7_MOBILE_BASE + i))")
  f7_vote_floor_args "$i"
  # A static full mesh, as gov5 wires its seven. Peering everyone through one
  # node instead would make that node the fleet's single point of failure for
  # a property -- connectivity -- that HotStuff-2 otherwise tolerates losing.
  for ((j = 0; j < F7_NODES; j++)); do
    ((j == i)) && continue
    F7_V_ARGS+=(--peer "/ip4/127.0.0.1/tcp/$((F7_P2P_BASE + j))/p2p/${F7_PEERIDS[$j]}")
  done
}

# AM43: a validator with no consensus journal abstains unless it is given a
# vote floor. F7_VOTE_FLOOR=<view> passes that view to every start of
# a node without a vote log (a floor below a node's own record stops its start,
# docs/OPERATOR_FAULTS.md section 10); otherwise
# 0 only for a node `up --fresh` just wiped (marker <node>/.fresh-floor0, which
# fleet7.sh removes once the validator is spawned) and that has no vote log.
# A `roll` relies on its journal; a lost journal is not quietly given 0.
# Nothing is passed to a binary that predates the flag.
f7_vote_floor_args() {
  local d
  d=$(f7_node_dir "$1")
  if [[ -z ${F7_VF_OK:-} ]]; then
    F7_VF_OK=no
    "$F7_BIN/examples/h2_validator" --help 2>&1 | grep -q -- --consensus.vote-floor && F7_VF_OK=yes
  fi
  [[ $F7_VF_OK == yes ]] || return 0
  [[ ! -e $d/consensus/vote-log.bin ]] || return 0
  if [[ -n ${F7_VOTE_FLOOR:-} ]]; then
    F7_V_ARGS+=(--consensus.vote-floor "$F7_VOTE_FLOOR")
  elif [[ -e $d/.fresh-floor0 ]]; then
    F7_V_ARGS+=(--consensus.vote-floor 0)
  fi
  return 0
}

# The SMT sibling of logical CPU c, as an offset: on this box `cpu0`'s
# siblings are `0,128`, so the sibling of c is c + 128.
f7_smt_offset() {
  local siblings
  siblings=$(cat /sys/devices/system/cpu/cpu0/topology/thread_siblings_list 2>/dev/null)
  case $siblings in
    *,*) echo $(( ${siblings##*,} - ${siblings%%,*} )) ;;
    *) echo 0 ;;
  esac
}

# f7_keep_cpus <cpu list> -- the list without the host's excluded CPUs, in taskset syntax.
#
# F7_EXCLUDE_CPUS (default: the contents of /data/blockchain/BAD-CPUS, empty when the file is
# missing) names logical CPUs no fleet process may run on. Written for this host's physical core 99
# (CPUs 99 and 227), which returns silently wrong results a few times per 10^8 operations
# (2026-11-16: one-bit flips in AVX2 output and a lost store; docs/NATIVE_FLEET7.md). The node's
# own core layout splits whatever affinity mask it is given, so a hole in the range is safe.
# F7_EXCLUDE_CPUS= (set and empty) keeps every CPU.
f7_keep_cpus() {
  local list=$1 ex=${F7_EXCLUDE_CPUS-$(cat /data/blockchain/BAD-CPUS 2>/dev/null)}
  ex=$(echo "$ex" | tr -dc '0-9,')
  [[ -n $ex ]] || { echo "$list"; return 0; }
  awk -v list="$list" -v ex="$ex" 'BEGIN {
    n = split(ex, e, ","); for (i = 1; i <= n; i++) if (e[i] != "") bad[e[i] + 0] = 1
    n = split(list, r, ","); out = ""
    for (i = 1; i <= n; i++) {
      m = split(r[i], ab, "-"); lo = ab[1] + 0; hi = (m > 1 ? ab[2] : ab[1]) + 0; start = -1
      for (c = lo; c <= hi + 1; c++) {
        if (c <= hi && !(c in bad)) { if (start < 0) start = c; continue }
        if (start >= 0) { out = out (out == "" ? "" : ",") (start == c - 1 ? start : start "-" (c - 1)); start = -1 }
      }
    }
    print out }'
}

# f7_fleet_cpus -- the CPUs the nodes (layers and validators) share, flood excluded.
#
# F7_NODES x F7_CORES_PER_NODE (7 x 32 = 224) unless F7_FLEET_CPUS says otherwise. The many-key
# legs (21 and 99 validators on one layer, docs/E1_MANY_KEYS.md) must not grow the budget with
# the key count: 99 x 32 would run past the host. They set F7_FLEET_CPUS=224 and the layer and
# the validators split it as for seven keys.
f7_fleet_cpus() { echo "${F7_FLEET_CPUS:-$((F7_NODES * F7_CORES_PER_NODE))}"; }

# f7_val_cpus -- CPUs set aside for the validator processes of a shared fleet.
#
# One-to-one, a node's validator runs on its execution layer's CPUs (0 here: nothing
# is set aside). With several keys on a layer, seven validator processes would sit on
# the layer's own cores, taking from the execution that is the point of the leg, so a
# shared fleet pins them on a small set of their own, F7_VAL_CPUS CPUs (default 16, 8
# physical cores, shared by all the validators), carved out of the fleet's total and
# placed at its end (after the largest layer layout, before the flood's cores).
# F7_VAL_CPUS=0 puts the validators back on their layer's CPUs.
f7_val_cpus() {
  ((F7_SHARED)) || { echo 0; return 0; }
  echo "${F7_VAL_CPUS:-16}"
}

# f7_el_cpus -- CPUs one execution layer gets (and the validators on it when none are
# set aside).
#
# One-to-one, this is F7_CORES_PER_NODE exactly. With fewer layers than validators the
# fleet keeps its total, F7_NODES x F7_CORES_PER_NODE less the validators' set, split
# over the layers in whole physical cores (224 CPUs, 16 for validators: one layer 208,
# four layers 52 each; the remainder of an uneven split stays idle rather than giving
# one layer more than another). F7_EL_CPUS=<n> caps a layer at n CPUs (even, with
# F7_PIN_PHYSICAL=1): the E=1 leg at 74 CPUs. The flood's cores are not touched by
# either (`f7_flood_cores`).
f7_el_cpus() {
  local total
  if [[ -n ${F7_EL_CPUS:-} ]]; then echo "$F7_EL_CPUS"; return 0; fi
  if ((F7_ELS == F7_NODES)); then echo "$F7_CORES_PER_NODE"; return 0; fi
  total=$(($(f7_fleet_cpus) - $(f7_val_cpus)))
  if [[ ${F7_PIN_PHYSICAL:-1} == 1 ]]; then
    echo $(( (total / 2 / F7_ELS) * 2 ))
  else
    echo $((total / F7_ELS))
  fi
}

# f7_pin_validator <validator> -- the taskset prefix for a validator process: its
# layer's (`f7_pin`) unless the fleet sets validator CPUs aside, in which case one
# shared set for all of them.
f7_pin_validator() {
  local i=$1 v off lo hi
  v=$(f7_val_cpus)
  if ((v == 0)); then f7_pin "${F7_EL_OF[$i]}"; return; fi
  [[ $F7_PIN == 1 ]] || return 0
  if [[ ${F7_PIN_PHYSICAL:-1} == 1 ]]; then
    off=$(f7_smt_offset)
    lo=$((F7_CORE_OFFSET + ($(f7_fleet_cpus) - v) / 2))
    hi=$((lo + v / 2 - 1))
    echo "taskset -c $(f7_keep_cpus "$lo-$hi,$((lo + off))-$((hi + off))")"
    return 0
  fi
  lo=$((F7_CORE_OFFSET + $(f7_fleet_cpus) - v))
  hi=$((lo + v - 1))
  echo "taskset -c $(f7_keep_cpus "$lo-$hi")"
}

# f7_pin <el index> -- echoes the taskset prefix for that execution layer, or nothing.
# Validators take the prefix of their layer (`f7_pin "$(f7_el_of i)"`).
#
# F7_PIN_PHYSICAL=1 (the default; 0 restores the old layout) gives each node
# whole physical cores: half as many core numbers, each with its SMT sibling.
# With F7_PIN_PHYSICAL=0, node i takes logical CPUs
# 32i..32i+31, and on a 128-core / 256-thread part whose siblings are
# (c, c+128) that puts node 0 on the same physical cores as node 4, 1 as 5,
# 2 as 6, and 3 as the generator -- seven nodes on 112 physical cores, every
# execution thread sharing a core with another node's. Measured before this
# was noticed: node 2's builder executing the same blocks 2-3x slower than
# node 0's.
f7_pin() {
  local i=$1 lo hi off cpus
  [[ $F7_PIN == 1 ]] || return 0
  cpus=$(f7_el_cpus)
  # F7_PIN_SWAP=a:b (default unset: today's layout) gives node a the CPU list of
  # node b and the reverse; ports, datadirs and the feed order keep their index.
  # A measurement variable: it tells whether a node's cost follows the cores or
  # the node. Refused with a mapped fleet, where "node" is two things.
  if [[ -n ${F7_PIN_SWAP:-} ]]; then
    if ((F7_MAPPED)) || ((F7_SHARED)); then
      echo "fleet7-env: F7_PIN_SWAP is not defined for a fleet with F7_EL_MAP (layers are not nodes)" >&2
      return 1
    fi
    local sa=${F7_PIN_SWAP%%:*} sb=${F7_PIN_SWAP##*:}
    if ((i == sa)); then i=$sb; elif ((i == sb)); then i=$sa; fi
  fi
  if [[ ${F7_PIN_PHYSICAL:-1} == 1 ]]; then
    off=$(f7_smt_offset)
    lo=$((F7_CORE_OFFSET + i * cpus / 2))
    hi=$((lo + cpus / 2 - 1))
    echo "taskset -c $(f7_keep_cpus "$lo-$hi,$((lo + off))-$((hi + off))")"
    return 0
  fi
  lo=$((F7_CORE_OFFSET + i * cpus))
  hi=$((lo + cpus - 1))
  echo "taskset -c $(f7_keep_cpus "$lo-$hi")"
}

# f7_flood_cores -- the CPUs left for the load generator, in taskset syntax.
#
# The same arithmetic `fleet7-bench.sh` pins the flood with, lifted here so
# `fleet7.sh print` and the bench cannot disagree about it. With
# F7_PIN_PHYSICAL=1 the nodes take the first `F7_NODES * F7_CORES_PER_NODE / 2`
# physical cores and their siblings, and what is left is everything from there
# to the last physical core, plus those siblings: 7 x 32 leaves 112-127,240-255
# and 4 x 56 leaves exactly the same sixteen physical cores. Both fit 256
# without a node and the generator ever sharing one.
f7_flood_cores() {
  local off lo hi
  if [[ ${F7_PIN_PHYSICAL:-1} == 1 ]]; then
    off=$(f7_smt_offset)
    lo=$((F7_CORE_OFFSET + $(f7_fleet_cpus) / 2))
    hi=$((off - 1))
    f7_keep_cpus "${F7_FLOOD_CORES:-$lo-$hi,$((lo + off))-$((hi + off))}"
    return 0
  fi
  f7_keep_cpus "${F7_FLOOD_CORES:-$((F7_CORE_OFFSET + $(f7_fleet_cpus)))-$(($(nproc) - 1))}"
}

# f7_check_shared_ready -- a layer shared by several keys must dedupe their imports.
#
# Without `N42_IMPORT_ONCE=1` in the layer's environment, each key's request for the
# same block executes it again (docs/SHARED_EXECUTION_SCOPE.md section 2): the leg would
# measure k-fold execution and report it as shared execution. The binary is checked
# for the switch too. F7_ALLOW_UNGATED=1 for a deliberate measurement of exactly that.
f7_check_shared_ready() {
  ((F7_SHARED)) || return 0
  [[ ${F7_ALLOW_UNGATED:-0} == 1 ]] && return 0
  [[ ${N42_IMPORT_ONCE:-} == 1 ]] || {
    echo "fleet7-env: $F7_ELS layers for $F7_NODES validators needs N42_IMPORT_ONCE=1 (F7_ALLOW_UNGATED=1 to run without)" >&2
    return 1
  }
  if [[ -x $F7_BIN/n42 ]] && ! grep -aq N42_IMPORT_ONCE "$F7_BIN/n42"; then
    echo "fleet7-env: $F7_BIN/n42 does not know N42_IMPORT_ONCE; build it from a commit that has the import-once registry" >&2
    return 1
  fi
  return 0
}

# f7_check_layout -- refuse a core layout that does not fit, and say why.
#
# Two nodes sharing a physical core is not a crash, it is a slow node: measured
# here before the physical pinning existed, node 2's builder executed the same
# blocks 2-3x slower than node 0's and nothing said so. So the arithmetic is
# checked where it is written rather than discovered in a leg's numbers.
f7_check_layout() {
  local off cpus phys used per
  [[ $F7_PIN == 1 ]] || return 0
  cpus=$(nproc)
  per=$(f7_el_cpus)
  # The layers together may not take more than the fleet's total: the rest belongs to
  # the flood (`f7_flood_cores`), and a layer that spilled into it would share physical
  # cores with the generator.
  if [[ -n ${F7_VAL_CPUS:-} ]] && ! ((F7_SHARED)); then
    echo "fleet7-env: F7_VAL_CPUS is for a fleet with fewer layers than validators (F7_EL_MAP); here every validator runs on its node's CPUs" >&2
    return 1
  fi
  ((F7_ELS * per + $(f7_val_cpus) <= $(f7_fleet_cpus))) || {
    echo "fleet7-env: $F7_ELS layers x $per CPUs + $(f7_val_cpus) for validators exceed the fleet's $(f7_fleet_cpus) CPUs ($F7_NODES x $F7_CORES_PER_NODE unless F7_FLEET_CPUS is set); the flood's cores would be taken" >&2
    return 1
  }
  ((($(f7_val_cpus)) % 2 == 0)) || { echo "fleet7-env: F7_VAL_CPUS=$(f7_val_cpus) is odd; a physical core is two CPUs" >&2; return 1; }
  if [[ ${F7_PIN_PHYSICAL:-1} == 1 ]]; then
    off=$(f7_smt_offset)
    ((off > 0)) || { echo "fleet7-env: F7_PIN_PHYSICAL=1 on a host without SMT siblings" >&2; return 1; }
    ((per % 2 == 0)) || {
      echo "fleet7-env: $per CPUs a layer is odd; a physical core is two CPUs" >&2
      return 1
    }
    # `f7_pin`'s layout is: physical cores are 0..off-1 and their siblings are
    # off..2*off-1, so the sibling offset IS the physical core count.
    phys=$((F7_ELS * per / 2))
    used=$((F7_CORE_OFFSET + phys))
    ((used <= off)) || {
      echo "fleet7-env: $F7_ELS nodes x $per CPUs need $used physical cores" >&2
      echo "            but this host has $off of $cpus CPUs (siblings at +$off)." >&2
      echo "            Nodes would share physical cores; lower F7_CORES_PER_NODE or F7_NODES." >&2
      return 1
    }
  else
    used=$((F7_CORE_OFFSET + F7_ELS * per))
    ((used <= cpus)) || {
      echo "fleet7-env: $F7_ELS x $per CPUs from $F7_CORE_OFFSET exceed $cpus" >&2
      return 1
    }
  fi
  return 0
}

# ------------------------------------------------------------ process ops ---
# f7_spawn <pidfile> <logfile> <command...> -- start detached, and record the
# pid of the process that actually runs.
#
# NOT `setsid cmd & echo $!`. setsid execs in place when the caller is not
# already a process group leader and forks when it is, so `$!` is the node's pid
# most of the time and setsid's pid the rest of the time -- and which one you
# get depends on the shell that happened to call it. Observed here: one node's
# pidfile was off by one, `f7_stop` looked up a pid that no longer existed,
# decided the node was not running, and `down` reported "fleet stopped" with a
# node still holding its ports. The next `up --fresh` would have deleted that
# node's datadir underneath it.
#
# The shell writes its own pid and then execs, so the file names the process
# that will still be there afterwards, whichever way setsid goes.
f7_spawn() {
  local pidfile=$1 logfile=$2
  shift 2
  setsid bash -c 'echo $$ > "$1"; exec "${@:3}" >> "$2" 2>&1 < /dev/null' _     "$pidfile" "$logfile" "$@" &
  # Give the exec a moment, then check the file names something plausible.
  # Polled every 20 ms (it was 200 ms): a launch of 99 validators spent 20 s in this loop alone,
  # long enough for the first members to start timing out views before a quorum existed.
  for _ in $(seq 1 100); do
    [[ -s $pidfile ]] && return 0
    sleep 0.02
  done
  echo "warning: $pidfile was never written" >&2
  return 1
}

# f7_pid <index> <el|v> -- <index> is a validator for `v` and an execution layer for `el`
# (the same number when the fleet is one-to-one). The recorded pid, only if it is alive and is still
# the process we started. A stale pidfile can name something else entirely
# after a reboot, and a fleet script that "stopped" such a pid would kill it.
f7_pid() {
  local d pid comm want
  case $2 in el) want=n42; d=$(f7_el_dir "$1");; v) want=h2_validator; d=$(f7_node_dir "$1");; *) return 1;; esac
  [[ -r $d/$2.pid ]] || return 1
  pid=$(awk '{print $1; exit}' "$d/$2.pid" 2>/dev/null) || return 1
  [[ -n ${pid:-} ]] || return 1
  kill -0 "$pid" 2>/dev/null || return 1
  comm=$(cat "/proc/$pid/comm" 2>/dev/null) || return 1
  [[ $comm == "$want"* ]] || return 1
  echo "$pid"
}

# f7_stop <index> <el|v> [timeout] -- SIGTERM and wait. NEVER SIGKILL: a hard
# kill truncates the MDBX spill and leaves the QMDB forest snapshot behind the
# database head, which is a node that will not start again.
f7_stop() {
  local i=$1 what=$2 timeout=${3:-120} pid waited=0
  pid=$(f7_pid "$i" "$what") || return 0
  kill -TERM "$pid"
  while kill -0 "$pid" 2>/dev/null; do
    ((waited >= timeout)) && {
      echo "node $i $what (pid $pid) did not exit in ${timeout}s -- NOT killing; investigate" >&2
      return 1
    }
    sleep 1
    waited=$((waited + 1))
  done
}

f7_rotate_logs() {
  local d=$1 stamp f
  stamp=$(date +%Y%m%d-%H%M%S)
  for f in "$d"/*.log; do
    [[ -s $f ]] && mv "$f" "$f.$stamp"
  done
  return 0
}

# f7_height <el index> -- the execution layer's head, or nothing if it is not up.
f7_height() {
  curl -s --max-time 5 -X POST -H 'content-type: application/json' \
    --data '{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}' \
    "http://127.0.0.1:$((F7_HTTP_BASE + $1))" |
    python3 -c "import sys,json;print(int(json.load(sys.stdin)['result'],16))" 2>/dev/null
}

# f7_hash_at <el index> <number>
f7_hash_at() {
  curl -s --max-time 5 -X POST -H 'content-type: application/json' \
    --data "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_getBlockByNumber\",\"params\":[\"0x$(printf %x "$2")\",false]}" \
    "http://127.0.0.1:$((F7_HTTP_BASE + $1))" |
    python3 -c "import sys,json;b=json.load(sys.stdin).get('result');print(b['hash'] if b else 'none')" 2>/dev/null
}

# Peer ids are needed by every caller that builds validator args; resolve them
# once here so no script computes its own and drifts.
F7_PEERIDS=()
f7_load_peerids() {
  local i
  ((${#F7_PEERIDS[@]} == F7_NODES)) && return 0
  F7_PEERIDS=()
  for ((i = 0; i < F7_NODES; i++)); do
    F7_PEERIDS+=("$(f7_peer_id "$i")")
  done
}
