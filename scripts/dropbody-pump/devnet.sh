#!/usr/bin/env bash
# A four-member all-Rust profile-1 devnet for the drop-body / pump-flood correctness tests
# (docs/OPEN_ISSUES.md "Committed block without a body: no standing re-fetch").
# Every member runs its own execution layer; every member dials every other through the
# netfault proxy (scripts/netfault), so a member's inbound bytes can be cut without code changes.
# TEST CHAIN ONLY: the V1 profile-1 test genesis (chain 1144, public test keys) with
# baseTimeoutMs 12000 (chain 94's timer) and timestamp = now.
#
#   devnet.sh init | up | down | stop <i> | start <i> | status | heights
#
#   DB_ROOT   run directory (required); member i: $DB_ROOT/m<i>/{el,consensus,bls.key,node.key,peer-id}
#   DB_BIN    flat binary directory with n42, h2_validator, h2_keygen (required)
#   DB_CPUS   taskset list (default 0-98,100-226,228-255: cores 99/227 are faulty on this host)
#   DB_VARIANT=offloop  NOT profile 1: the native devnet genesis (n42_devnet.json, chain 1143, keys from
#             h2_keygen --seed n42-devnet-validator) with period 8 s / baseTimeout 12 s, and every validator
#             with N42_GOSSIP_OFF_LOOP=1 (the inbound pump of h2-net/src/pump.rs; profile 1 refuses it)
#   DB_RELAY=1  also an operator relay r4 and a follower f5 (both `h2_validator --observer`, each with its
#             own EL): the relay dials every member's real port and is on every member's allowlist
#             (--allow-peer); the follower dials the relay only. `relay-up` / `heights` include them.
#   DB_ALLOWLIST=0  members run without --p2p.allowlist (default 1: with it)
#   DB_STALE=i:j  member i's --peer entry for member j carries a stale peer id (flood fix phase 1:
#             member i refuses j, logs the stale-member ERROR; the others commit)
#   DB_VBF=1  flood fix phase 2: members run --p2p.gossip-vbf (verify before forward) and name each
#             --peer with its member index (`<j>=<addr>`, the own-signed lane and the amendment-2 B map)
#   DB_N=7    seven members (default 4): validators 4-6 are added to the test genesis with keys of the
#             same public test derivation; not with DB_RELAY (the relay and follower use indices 4 and 5)
#   DB_BLOCK_MS / DB_TIMEOUT_MS  blockIntervalMs / baseTimeoutMs of the test genesis (default 8000 / 12000)
#   DB_METRICS=1  every validator serves Prometheus metrics at 127.0.0.1:36700+i (+ DB_PORT_OFFSET)
#   DB_GOSSIP_ARGS  extra flags for every member, e.g. "--p2p.gossip-msg-budget 512:256
#             --p2p.gossip-own-budget 50:50 --p2p.gossip-backpressure 67108864:134217728"
#             (GOSSIP-BP-RS-PORT bucket sizes; word-split on purpose)
#   Ports: libp2p 36100+i, EL HTTP 36200+i, authrpc 36300+i, EL p2p 36400+i, proxy 36600 + 10*i + j.
#   (relay i=4, follower i=5)
# Processes are started with setsid and stopped by their own process group (pid files); nothing
# else is touched.
set -u
REPO=$(cd "$(dirname "$0")/../.." && pwd)
R=${DB_ROOT:?DB_ROOT}; B=${DB_BIN:?DB_BIN}; CPUS=${DB_CPUS:-0-98,100-226,228-255}
BASE_GENESIS=$REPO/crates/n42/qmdb-reth/testdata/profile1/gov5/V1/genesis_8s.json
VARIANT=${DB_VARIANT:-p1}; VENV=()
[ $VARIANT = offloop ] && { BASE_GENESIS=$REPO/crates/chainspec/res/genesis/n42_devnet.json; VENV=(N42_GOSSIP_OFF_LOOP=1); }
N=${DB_N:-4}; G=$R/genesis.json
[ $N -gt 4 ] && [ "${DB_RELAY:-0}" = 1 ] && { echo "DB_RELAY needs DB_N=4 (the relay and follower are indices 4 and 5)" >&2; exit 1; }; NF=$REPO/scripts/netfault/netfault.py
# DB_PORT_OFFSET (default 0) moves every port, for a box where 361xx-366xx are taken.
O=${DB_PORT_OFFSET:-0}
p2p() { echo $((36100 + O + $1)); }; http() { echo $((36200 + O + $1)); }; auth() { echo $((36300 + O + $1)); }; elp() { echo $((36400 + O + $1)); }
proxy() { echo $((36600 + O + 10 * $1 + $2)); }
log() { echo "$(date -u +%FT%T.%3NZ) $*" | tee -a $R/devnet.log; }
alive() { [ -n "${1:-}" ] && kill -0 "$1" 2>/dev/null; }
secret_of() { python3 -I -c "import hashlib,sys;print('0x00'+hashlib.sha256(f'n42-profile1-test-validator-{sys.argv[1]}'.encode()).hexdigest()[2:])" "$1"; }
rpc() { curl -s -m 2 -H 'content-type: application/json' -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$2\",\"params\":$3}" http://127.0.0.1:$1; }
height() { rpc $(http $1) eth_blockNumber '[]' | python3 -I -c 'import sys,json;print(int(json.load(sys.stdin)["result"],16))' 2>/dev/null || echo -; }

stale_id() { $B/h2_keygen --libp2p-peer-id "$(python3 -I -c "import hashlib;print(hashlib.sha256(b'dropbody-stale-node-key').hexdigest(),end='')")"; }

init_observer() {  # $1 = dir name (r4 / f5): EL datadir, a BLS key outside the set, a node key
  local m=$R/$1
  mkdir -p $m; chmod 700 $m
  (umask 077; secret_of "allowlist-$1" | tr -d '\n' > $m/bls.key
   python3 -I -c "import hashlib,sys;print(hashlib.sha256(f'dropbody-node-key-{sys.argv[1]}'.encode()).hexdigest(),end='')" $1 > $m/node.key)
  $B/h2_keygen --libp2p-peer-id "$(cat $m/node.key)" > $m/peer-id || exit 1
  taskset -c $CPUS $B/n42 init --datadir $m/el --chain $G > $m/init.log 2>&1 || { echo "init $1 failed" >&2; exit 1; }
}

cmd_init() {
  [ -e $R/m0 ] && { echo "$R/m0 exists; use a fresh DB_ROOT" >&2; exit 1; }
  mkdir -p $R; (cd $B && sha256sum n42 h2_validator h2_keygen) > $R/bin.sha256
  local extra=""
  for i in $(seq 4 $((N - 1))); do extra="$extra $($B/h2_keygen --bls-public-key "$(secret_of $i)" 2>/dev/null)"; done
  python3 -I - "$BASE_GENESIS" "$G" "${DB_BLOCK_MS:-8000}" "${DB_TIMEOUT_MS:-12000}" $extra <<'PY' || exit 1
import hashlib, json, sys, time
g = json.load(open(sys.argv[1]))
block_ms, timeout_ms, extra = int(sys.argv[3]), int(sys.argv[4]), sys.argv[5:]
h = g["config"]["hotstuff"]
if "baseTimeoutMs" in h:
    h["baseTimeoutMs"] = timeout_ms
    h["blockIntervalMs"] = block_ms
    h["maxTimeoutMs"] = max(h.get("maxTimeoutMs", 0), 4 * timeout_ms)
else:  # the native devnet's field names
    h["baseTimeout"] = timeout_ms
    h["period"] = block_ms // 1000
# Validators 4.. (DB_N): the public test derivation, addresses derived from the key.
for key in extra:
    key = key if key.startswith("0x") else "0x" + key
    h["validators"].append({"address": "0x" + hashlib.sha256(bytes.fromhex(key[2:])).hexdigest()[:40], "blsKey": key})
g["timestamp"] = hex(int(time.time()) // 8 * 8)
json.dump(g, open(sys.argv[2], "w"), indent=2)
PY
  openssl rand -hex 32 > $R/jwt.hex
  for i in $(seq 0 $((N - 1))); do
    m=$R/m$i; mkdir -p $m; chmod 700 $m
    if [ $VARIANT = offloop ]; then
      [ -d $R/keys ] || $B/h2_keygen --count 4 --seed n42-devnet-validator --out-dir $R/keys > /dev/null
      (umask 077; tr -d '\n' < $R/keys/validator-$i.key > $m/bls.key)
    fi
    (umask 077; [ $VARIANT = offloop ] || secret_of $i | tr -d '\n' > $m/bls.key
     python3 -I -c "import hashlib,sys;print(hashlib.sha256(f'dropbody-node-key-{sys.argv[1]}'.encode()).hexdigest(),end='')" $i > $m/node.key)
    $B/h2_keygen --libp2p-peer-id "$(cat $m/node.key)" > $m/peer-id || exit 1
    if ! taskset -c $CPUS $B/n42 init --datadir $m/el --chain $G > $m/init.log 2>&1; then
      # Profile 1 (AM39): extraData must be the config digest, which the refusal names; a changed
      # timer changes it. Write it in once and retry.
      dg=$(/usr/bin/grep -aoE 'configDigest 0x[0-9a-f]{64}' $m/init.log | awk '{print $2}')
      [ -n "$dg" ] && [ $i = 0 ] || { echo "init $i failed: $m/init.log" >&2; exit 1; }
      python3 -I -c "import json,sys;g=json.load(open(sys.argv[1]));g['extraData']=sys.argv[2];json.dump(g,open(sys.argv[1],'w'),indent=2)" $G $dg
      rm -rf $m/el; taskset -c $CPUS $B/n42 init --datadir $m/el --chain $G > $m/init.log 2>&1 || { echo "init $i failed" >&2; exit 1; }
    fi
  done
  if [ "${DB_RELAY:-0}" = 1 ]; then init_observer r4; init_observer f5; fi
  python3 -I - $R $O $N <<'PY'
import json, sys
r, o, n = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
members = [{"id": i, "client": "rs", "host": "127.0.0.1", "p2p_port": 36100 + o + i,
            "peer_id": open(f"{r}/m{i}/peer-id").read().strip()} for i in range(n)]
json.dump({"port_base": 36600 + o, "port_stride": 10, "listen_host": "127.0.0.1", "log_dir": f"{r}/netfault",
           "counter_interval_s": 5, "members": members}, open(f"{r}/netfault.json", "w"), indent=1)
PY
  log "init: $(sed 's/\x1b\[[0-9;]*m//g' $R/m0/init.log | /usr/bin/grep -aoE 'hash=0x[0-9a-f]{64}' | tail -1) bin $(cut -c1-16 $R/bin.sha256 | tr '\n' ' ')"
}

start_proxy() {
  alive "$(cat $R/proxy.pid 2>/dev/null)" && return 0
  mkdir -p $R/netfault
  python3 -I $NF ports --config $R/netfault.json > $R/netfault/ports.txt || { echo "proxy ports busy" >&2; exit 1; }
  setsid python3 -I $NF run --config $R/netfault.json --log-dir $R/netfault > $R/netfault/proxy.out 2>&1 < /dev/null &
  echo $! > $R/proxy.pid; sleep 1
}

start_el() {
  local i=$1 m=$R/${2:-m$1}
  env -i PATH=/usr/bin:/bin HOME=$HOME setsid taskset -c $CPUS $B/n42 node --datadir $m/el --chain $G \
    --authrpc.addr 127.0.0.1 --authrpc.port $(auth $i) --authrpc.jwtsecret $R/jwt.hex \
    --http --http.addr 127.0.0.1 --http.port $(http $i) --http.api eth,net,web3,txpool \
    --addr 127.0.0.1 --port $(elp $i) --discovery.port $(elp $i) --disable-discovery --max-inbound-peers 0 --max-outbound-peers 0 \
    --disable-tx-gossip --ipcdisable --color never >> $m/el.log 2>&1 < /dev/null &
  echo $! > $m/el.pid
  for _ in $(seq 1 120); do ss -Hltn "sport = :$(auth $i)" | /usr/bin/grep -q . && return 0; sleep 0.5; done
  echo "EL $i did not open authrpc" >&2; return 1
}

start_v() {
  local i=$1 m=$R/m$1 peers=() j
  for j in $(seq 0 $((N - 1))); do
    [ $j = $i ] && continue
    local id; id=$(cat $R/m$j/peer-id)
    [ "${DB_STALE:-}" = "$i:$j" ] && id=$(stale_id)
    if [ "${DB_VBF:-0}" = 1 ]; then
      peers+=(--peer $j=/ip4/127.0.0.1/tcp/$(proxy $i $j)/p2p/$id)
    else
      peers+=(--peer /ip4/127.0.0.1/tcp/$(proxy $i $j)/p2p/$id)
    fi
  done
  # Flood fix phase 2: verify before forward, off unless DB_VBF=1.
  [ "${DB_VBF:-0}" = 1 ] && peers+=(--p2p.gossip-vbf)
  # The guard refuses to start without layer 1 or layer 2; block-sized layer 1
  # (GOSSIP-BP-RS-PORT) and the prototype's 512:256 budget with a 50:50 own lane by default.
  [ "${DB_VBF:-0}" = 1 ] && [[ "${DB_GOSSIP_ARGS:-}" != *--p2p.gossip-backpressure* ]] \
    && peers+=(--p2p.gossip-backpressure 67108864:134217728)
  [ "${DB_VBF:-0}" = 1 ] && [[ "${DB_GOSSIP_ARGS:-}" != *--p2p.gossip-msg-budget* ]] \
    && peers+=(--p2p.gossip-msg-budget 512:256)
  [ "${DB_VBF:-0}" = 1 ] && [[ "${DB_GOSSIP_ARGS:-}" != *--p2p.gossip-own-budget* ]] \
    && peers+=(--p2p.gossip-own-budget 50:50)
  # shellcheck disable=SC2206
  [ -n "${DB_GOSSIP_ARGS:-}" ] && peers+=(${DB_GOSSIP_ARGS})
  # Flood fix phase 1: the allowlist is an operator opt-in; DB_ALLOWLIST=0 runs without it.
  [ "${DB_ALLOWLIST:-1}" = 1 ] && peers+=(--p2p.allowlist)
  [ "${DB_ALLOWLIST:-1}" = 1 ] && [ -s $R/r4/peer-id ] && peers+=(--allow-peer $(cat $R/r4/peer-id))
  local fl=(); [ -s $m/consensus/vote-log.bin ] || fl=(--consensus.vote-floor 0)
  [ "${DB_METRICS:-0}" = 1 ] && fl+=(--metrics 127.0.0.1:$((36700 + O + i)))
  env -i PATH=/usr/bin:/bin HOME=$HOME RUST_LOG=info,n42=debug N42_H2_IDENTIFY_PRIVATE=1 "${VENV[@]}" setsid taskset -c $CPUS \
    $B/h2_validator --datadir $m/consensus --chain $G --index $i --bls-key-file $m/bls.key --node-key $m/node.key \
    --el http://127.0.0.1:$(auth $i) --el-rpc http://127.0.0.1:$(http $i) --jwt $R/jwt.hex \
    --listen /ip4/127.0.0.1/tcp/$(p2p $i) --propose "${peers[@]}" "${fl[@]}" >> $m/v.log 2>&1 < /dev/null &
  echo $! > $m/v.pid
  log "m$i validator started pid $(cat $m/v.pid) ${fl[*]} ${VENV[*]}"
}

start_observer() {  # $1 = index (4 relay, 5 follower), $2 = dir
  local i=$1 m=$R/$2 peers=() j
  if [ $2 = r4 ]; then
    for j in $(seq 0 $((N - 1))); do peers+=(--peer /ip4/127.0.0.1/tcp/$(p2p $j)/p2p/$(cat $R/m$j/peer-id)); done
  else
    peers+=(--peer /ip4/127.0.0.1/tcp/$(p2p 4)/p2p/$(cat $R/r4/peer-id))
  fi
  env -i PATH=/usr/bin:/bin HOME=$HOME RUST_LOG=info,n42=debug N42_H2_IDENTIFY_PRIVATE=1 setsid taskset -c $CPUS \
    $B/h2_validator --chain $G --index 0 --observer --bls-key-file $m/bls.key --node-key $m/node.key \
    --el http://127.0.0.1:$(auth $i) --el-rpc http://127.0.0.1:$(http $i) --jwt $R/jwt.hex \
    --listen /ip4/127.0.0.1/tcp/$(p2p $i) "${peers[@]}" >> $m/v.log 2>&1 < /dev/null &
  echo $! > $m/v.pid
  log "$2 observer started pid $(cat $m/v.pid)"
}

stop_pidfile() {  # SIGTERM the process group of the pid in $1, wait up to 60 s, then SIGKILL
  local p; p=$(cat $1 2>/dev/null) || return 0; alive $p || return 0
  kill -TERM -- -$p 2>/dev/null || kill -TERM $p
  for _ in $(seq 1 120); do alive $p || return 0; sleep 0.5; done
  kill -KILL -- -$p 2>/dev/null || kill -KILL $p; log "forced SIGKILL $1"
}

case ${1:-} in
  init) cmd_init ;;
  up)
    start_proxy
    for i in $(seq 0 $((N - 1))); do start_el $i || exit 1; done
    # The relay and the follower bind their ports before the members start dialling: a member's
    # (or the proxy's) outbound connection can take 36104/36105 from the ephemeral range.
    if [ -s $R/r4/peer-id ]; then
      start_el 4 r4 && start_el 5 f5 || exit 1
      start_observer 4 r4; start_observer 5 f5
    fi
    for i in $(seq 0 $((N - 1))); do start_v $i; done ;;
  start) start_el $2 && start_v $2 ;;
  stop) stop_pidfile $R/m$2/v.pid; stop_pidfile $R/m$2/el.pid; log "m$2 stopped" ;;
  down)
    for d in r4 f5; do [ -e $R/$d/v.pid ] && stop_pidfile $R/$d/v.pid; done
    for i in $(seq 0 $((N - 1))); do stop_pidfile $R/m$i/v.pid; done
    for d in r4 f5; do [ -e $R/$d/el.pid ] && stop_pidfile $R/$d/el.pid; done
    for i in $(seq 0 $((N - 1))); do stop_pidfile $R/m$i/el.pid; done
    stop_pidfile $R/proxy.pid; log "down" ;;
  heights) echo "$(for i in $(seq 0 $((N - 1))); do printf '%s ' "$(height $i)"; done)$([ -s $R/r4/peer-id ] && echo "relay=$(height 4) follower=$(height 5)")" ;;
  status)
    for i in $(seq 0 $((N - 1))); do m=$R/m$i
      echo "m$i el=$(alive $(cat $m/el.pid 2>/dev/null) && echo up || echo down) v=$(alive $(cat $m/v.pid 2>/dev/null) && echo up || echo down) height=$(height $i) commits=$(sed 's/\x1b\[[0-9;]*m//g' $m/v.log 2>/dev/null | /usr/bin/grep -ac '^COMMIT') timeouts=$(sed 's/\x1b\[[0-9;]*m//g' $m/v.log 2>/dev/null | /usr/bin/grep -ac 'view timed out')"
    done ;;
  *) sed -n '2,16p' "$0"; exit 2 ;;
esac
