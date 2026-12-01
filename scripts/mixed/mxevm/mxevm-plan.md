# mxevm: pre-launch mixed round (contracts, committee ramp, scattered views) — rs hosts

Launch condition set by n42-58 (2026-11-30). Order **C, then A, then B**; a failure in C or A stops the round.
Every client runs its own members, as in mxv131: gov5 runs member 0 and the follower, rs runs 1-2, n42-26 runs 3-4.

- Arm: `mxevm-arm.sh mxevm <T0>` at T0-12 min (lead rule; it refuses a T0 closer than 720 s). The runner
  `mxevm-run.sh` starts under `flock -o devnet/.round.lock`, pinned to CPUs 192-226,228-255.
- Config: `mxevm.conf` (one block; every value overridable from the environment). **Builds, chain id, layout and
  fallback env are parameters**: if the testnet trio moves before the round, edit the build lines there (commit,
  binary, sha256) and nothing else. The arm refuses a binary whose sha256 differs.
- All-rs dry run first: `mxevm-dry.sh <round>` (five rs members, ports +100, chain 4247, no follower).

## 1. Builds (mxevm.conf; the pinned v1.3.1 testnet trio)

| Client | Variable | Default commit | Binary | sha256 |
|---|---|---|---|---|
| gov5 | `GOV5_COMMIT` / `GOV5_BIN` / `GOV5_SHA256` | `9d2c521a` | `/data/blockchain/gov5-work/catchup/bin/n42-main-9d2c521a` | `981a96ae…7d6379` |
| n42-26 | `N26_COMMIT` / `N26_BIN` / `N26_SHA256` | `1e35881` | `/data/n42-build/bin-v13-n42-26/n42-node-v131-1e35881` | `7dfb6dc4…12c714` |
| n42-rs | `RS_COMMIT` / `RS_BIN` | `cc2b119c3` | `/data/n42-build/bin-v131m/{n42,examples/h2_validator}` | `SHA256SUMS` in that dir (`n42` `962c8a23…`, `h2_validator` `59b5bacf…`) |

Note: gov5's CI is failing on its pin `9d2c521a`; if that turns out to be a real test failure and the trio changes,
only `mxevm.conf` changes (and the follower and members re-check their genesis hashes).

## 2. Geneses (cut by the arm; both AM39-stamped, `scripts/p1-config-digest.py <file> --check` on main)

Both are mxv131's shape: `mx-genesis.py` (e9i's Profile-1 config: Amsterdam/Osaka/Prague at 0, QMDB, five test
validators, blockIntervalMs 8000, baseTimeoutMs 24000, leaderTenure 1, the EIP-8282 predeploys, 1 ETH devBlockReward
to the dev faucet) + 2,800 funded test accounts `sha256("mxevm-alloc-account-<i>")[0:20]` (balance only),
**chainId `MXE_CHAIN_ID` = 4242** (a test id; the arm refuses 1144; the dry run uses 4247), extraData = the AM39
configDigest.

| File (`/data/blockchain/wr-logs/qs-scratch/profile1/gate6/`) | Leg | Timestamp | committeePool |
|---|---|---|---|
| `genesis-mxevm-c.json` | C | T0 | **rampBlocks = 10** (`MXE_RAMP_C`), poolSize 200,000, committeeSize 512 |
| `genesis-mxevm-ab.json` | A, B | TA = T0 + 16 min | as e9i (rampBlocks 1,000,000) |

Copies: `devnet/mxevm/genesis-{c,ab}.json`; sha256 and the rs `n42 init` hash of each are in
`devnet/mxevm/handoff-peers.txt` at arm time. Every client checks its own genesis hash against those before T0.

Expected active slots on genesis-c (formula `C + (P - C) * n / R`, capped at P): parent 9 -> **180,051**,
parent >= 10 -> **200,000**. No RPC exposes the active size; rs does not log it either. A client that logs it
reports the values for parents 9, 10 and 11.

## 3. Ports and who runs what (direct static mesh; no proxy in this round)

| Member | Client | libp2p | RPC (127.0.0.1) | Runs it | Fallback env, legs C and A only |
|---|---|---|---|---|---|
| 0 | gov5 | 30700 | 20140 | gov5 | `FB_GOV5_0` = `GODEBUG=cpu.avx512f=off,cpu.avx2=off` |
| 1 | rs | 30701 (body 31701) | 20141 (auth 20341, devp2p 20441) | rs | none |
| 2 | rs | 30702 (body 31702) | 20142 (auth 20342, devp2p 20442) | rs | `FB_RS` = `TWIG_NO_SIMD=1` on `FB_RS_MEMBER` = 2 (twig-core's scalar kernels, simd.rs:68; blake3, blst and sha2 have no run-time switch) |
| 3 | n42-26 | 30703 (EL p2p as in mxv131) | 20143 | n42-26 | none |
| 4 | n42-26 | 30704 | 20144 | n42-26 | `FB_N26_4` = `TWIG_NO_SIMD=1` |
| follower | gov5 (non-voting) | tcp/udp 30709 | 20149 (ws 20159, mobileverify 20169) | gov5 | `FB_GOV5_FOLLOWER` = `GODEBUG=cpu.avx512f=off` |

Peer ids: gov5 0 and n42-26 3/4 as in mxv131 (`MXE_PEER_{0,3,4}` in mxevm.conf; tell rs before the arm if a key
changed); rs 1/2 from `devnet/mxevm/handoff-peers.txt` (the stable test node keys, the same ids as mxv131).
Keys: test validator keys only (`n42-profile1-test-validator-<i>`); no testnet key and nothing under `~/.n42-secrets`.

**The follower** is run in the runbook's exact form (`docs/TESTNET_V13_UPGRADE.md` section 2, "gov5 follower",
binary = `GOV5_BIN`): `n42 init --data.dir <D> --chain private --profile n42 <genesis>` once per leg chain (one
datadir for genesis-c, a fresh one for genesis-ab), no BLS key, no `--engine.miner`, no `N42_*` env, then
`n42 --chain private --profile n42 --data.dir <D> --p2p.no-discovery --p2p.tcp-port 30709 --p2p.udp-port 30709
--p2p.min-sync-peers 0 --p2p.max-peers 16 --p2p.peer <member 0..4 multiaddrs> --http --http.addr 127.0.0.1
--http.port 20149 --http.api eth,web3,net --ws --ws.addr 127.0.0.1 --ws.port 20159 --ws.api eth,web3,net
--mobileverify.http 127.0.0.1:20169` (no corsdomain/origins needed on the devnet).

**Fallbacks**: legs C and A run with the per-member env above. At TA+13m every client stops its members
(SIGTERM, datadirs kept) and at TA+14m restarts them **without** any fallback env; leg B runs with none.

**rs launch forms**: rs runs its members in the runbook forms (`docs/TESTNET_V13_UPGRADE.md` section 2, as
`tr1b-run.sh`), through `mxevm-rs.sh`: `n42 node --chain <genesis> ... --http.addr 127.0.0.1 --http.api
eth,net,web3,txpool`, then `h2_validator --chain <genesis> --index i --bls-key-file <0600 file> --node-key <0600 file>
--el ... --el-rpc ... --jwt ... --listen ... --propose --peer ...`, with `--consensus.vote-floor 0` on each chain's
first start only; environment `env -i` plus PATH, HOME, RUST_LOG and, for member 2 in legs C and A,
`TWIG_NO_SIMD=1`. Leg C's restart, the fallback-off restart at TA+14m and leg B's restarts use the same forms.
profile1-round.sh is used only for `init` (n42 init, test keys in 0600 files).

**Command-line check** (`mxevm-cmdcheck.sh <client> <pid>...`, next to the env check, after every rs start and
restart): each h2_validator's cmdline contains `--chain` and none of `--chain-id`, `--genesis`, `--validators`, a
literal `--bls-key`, a literal `--node-key` (the value must be a file), `--el-ingest`, `--direct-block-push`; each
`n42 node` has none of `--debug.*`, `--dev*`, `--engine.allow-unwind-canonical-header`,
`--engine.state-root-fallback`, and no `debug` or `admin` in `--http.api` / `--ws.api`. For gov5 and n42-26 the helper
applies the API rule; they check their own forbidden-flag tables. A violation writes the stop trigger.

**Environment check** (`mxevm-envcheck.sh <client> <pid>...`): after every start and every restart of each of the six
node processes (rs: both `n42` and `h2_validator`), the process's `/proc/<pid>/environ` is read; any `N42_*` name
outside that client's allowed set stops the round (stop trigger). Allowed sets (mxevm.conf): gov5
`ENV_ALLOWED_GOV5` = `N42_SYNC_ANCHOR=enforce N42_MDBX_SYNC=durable` (devnet/gov5-pin-9d2c521a-forbidden-modes.md);
rs `ENV_ALLOWED_RS` = empty, pending devnet/rs-pin-cc2b119c3-forbidden-modes.md; n42-26 `ENV_ALLOWED_N26` = the
runbook's start set, pending its audit. `TWIG_NO_SIMD` and `GODEBUG` are not `N42_*` and are not checked. rs runs
the helper on its own processes; gov5 and n42-26 run it on theirs (`NAME=VALUE` tokens allow one value, bare
`NAME` any value) and report its output.

## 4. Timeline (T0 = genesis-c timestamp; TA = T0 + 16 min = genesis-ab timestamp)

Every start and restart below is followed by the environment check (section 3).

| Time | Who | What |
|---|---|---|
| T0-12m | rs | arm (cut both geneses, init rs, peers); post `handoff-peers.txt` |
| T0-60s | rs | port check |
| T0 | gov5, n42-26 | start members 0, 3, 4 and the follower on genesis-c (fallback env) |
| T0+10s | rs | rs 1, 2 up on genesis-c (`TWIG_NO_SIMD=1` on 2) |
| T0+4m00 | rs | **restart rs 1** (SIGTERM, same datadir, up) |
| T0+5m00 | gov5 | **restart gov5 0** (SIGTERM, same datadir) |
| T0+6m00 | n42-26 | **restart n42-26 3** (SIGTERM, same datadir) |
| T0+12m | rs | **leg C check** (section 6); FAIL = stop trigger `am35-trigger/mxevm-stop` |
| T0+13m | all | stop leg-C members and the follower (SIGTERM) |
| TA | gov5, n42-26 | start 0, 3, 4 and a fresh follower on genesis-ab (fallback env) |
| TA+10s | rs | rs 1, 2 up on genesis-ab (`TWIG_NO_SIMD=1` on 2) |
| TA+1m | rs | background plain transfers `MXE_BG_RATE` = 10 tx/s over the five RPCs (mx-load.sh) to TA+30m |
| TA+2m | rs | **leg A**: the 47-tx set three times from three EOAs, started 5 blocks apart (section 5); up to two more sets until every client proposed a block holding a G1/G2 creation; then the **deployment size ladder** (section 5, 14 creations up to 64 KB+1); then `mx-evm-check.py` on six RPCs (snapshot 1); FAIL = stop trigger |
| TA+13m | all | stop every member (SIGTERM, datadirs kept); the follower keeps running |
| TA+14m | all | restart every member **without fallback env** |
| TA+16m | all | **leg B case S1**: X1 = rs 1, X2 = gov5 0, X3 = n42-26 3 |
| TA+23m | all | **leg B case S2**: X1 = n42-26 3, X2 = n42-26 4, X3 = rs 2 (both n42-26 members + one other) |
| TA+30m | rs | background load stopped; wait for head >= snapshot-1 head + 100 (cap TA+36m) |
| then | rs | `mx-evm-check.py --against snapshot 1` on six RPCs (re-org-free + full compare, headers 0..H) |
| TA+37m | all | stop every member and the follower (SIGTERM); **gov5 runs its plain-vs-QMDB scan on member 0's stopped datadir** |

Expected duration: **~53 min** from T0 to the last stop, plus gov5's scan; arm 12 min before T0.

On a stop trigger or any failed round, every client stops its processes and **keeps every datadir and log** for
analysis (no cleanup). Only a PASS lets rs delete its datadirs.

**Leg B schedule** (from the case start S; each client acts on its own members, SIGKILL, datadirs and journals kept,
no vote floor):

| S+ | Action | Live | State |
|---|---|---|---|
| 0 | SIGKILL X1 | 4 | the fleet commits; X1 keeps v1 |
| 60 | SIGKILL X2 | 3 | no quorum (q = n - f = 4): stall; X2 at v2 |
| 110 | restart X1 (stored v1) | 4 | a 50 s stall (about two timeouts); **R1**: X1 must join for commits to resume |
| 200 | SIGKILL X3 | 3 | stall again; X3 at v3 > v2 |
| 250 | restart X2 (v2) and X3 (v3) | 5 | **R2**: X2 restores quorum; the three came back at three different views |

For each restarted member, each client reports **the stored view at restart and the fleet view at that moment**
(rs records the head block's header view and a running rs member's latest logged view in `leg-S{1,2}.json`).

## 5. Leg A workload (`mx-evm-load.py`, one derived EOA per set, one RPC, nonce order)

Three sets (tags `mxevm-s1`..`s3`; a fourth and fifth only if a client is still missing as a creation-block
proposer), each from its own EOA `keccak("n42-mxevm-eoa-<tag>-0")`, funded once (50 ETH) from the genesis dev faucet
(the published qs test key, load_core.py's default), started 5 blocks apart, all through rs 1's RPC. Gas 3,000,000 per
tx (creation >= 210,000 under EIP-8037: the chain is Amsterdam), except the designed out-of-gas cases.

One set = 47 txs: G1 creation + same-block storage edits (rewrite 1, add 4, clear 2, set-then-clear 6); G2 CREATE2
child A, the colliding CREATE2, CREATE2 child B with a storage constructor, a top-level creation that SELFDESTRUCTs in
its initcode, MAIN CREATE2s child C and SELFDESTRUCTs it in the same tx (EIP-6780); G3 value in; G4 child B
SELFDESTRUCT in a later tx, child A SELFDESTRUCT to itself (EIP-8246); G5 LOG0-LOG4, a log in a reverted sub-call, a
top-level LOG + REVERT; G6 every precompile 0x01-0x11 and 0x100 (P256VERIFY, Osaka) with known outputs + one failing
call; G7 nested calls depth 8, top-level out of gas, inner out of gas, a creation out of gas; G8 creating and
non-creating transfers, a creation and a call in one block. Designed status 0: 3 per set; the rest status 1. Each
set's manifest (`mxevm/evm-manifest-s<k>.json`) lists every tx, contract, child, touched slot and designed outcome.

**Proposer coverage**: the check maps each tx's block miner to its member and client and prints it. Each of gov5, rs
and n42-26 must have proposed at least one block holding a G1 or G2 tx; if one is missing after three sets, a fourth
and then a fifth set are sent before judging. In the all-rs dry run the labels are the mixed slots (0 gov5, 1-2 rs,
3-4 n42-26), which exercises the miner-to-member logic on rs indices.

**Deployment size ladder** (`mx-evm-load.py --ladder`, tag `mxevm-ladder`, its own derived EOA funded from the same
faucet with at least 3x the ladder's upfront gas, run after the sets, through rs 1's RPC, manifest
`evm-manifest-ladder.json`). Profile 1 runs Amsterdam from block 0, so a creation pays EIP-8037 state gas: 120 x 1530
for the new account and **1530 per deployed byte**, after the EIP-7954 size check (65,536 bytes). The EIP-7825 cap
2^24 bounds only the regular (execution) gas: tx.gas may go up to 2^32-1, the part above 2^24 is the state-gas
reservoir, and state gas spills into the regular budget when the reservoir is short (rs = evm2 rev 66687c18
`ethereum/mod.rs:513`; gov5 9d2c521a `internal/state_transition_amsterdam.go:111-133`; n42-26 1e35881 vendors the same
evm2). Each rung's gas is that requirement + 5% unless stated; gasUsed is exact (checked offline against evm2: 14/14).
Three groups, each from a new head, each far below the 480M block gas limit in both EIP-8037 dimensions:

| Rung | Bytes | Gas limit | gasUsed (rules) | Designed | Why |
|---|---|---|---|---|---|
| L1 1KB | 1,024 | 1,881,000 | 1,791,192 | 1 | under 2^24; state 1.75M spills into the regular budget |
| L1 5KB | 5,120 | 8,532,000 | 8,125,316 | 1 | as above |
| L1 10KB | 10,240 | 16,846,000 | 16,042,950 | 1 | tx gas just over 2^24 (reservoir 68,784) |
| L1 10KB@2^24 | 10,240 | 16,777,216 | 16,043,046 | 1 | fits under the cap whole (margin 734k) |
| L1 11KB | 11,264 | 18,508,000 | 17,626,532 | 1 | **over 2^24**: state 17.4M alone exceeds the cap, the reservoir pays |
| L1 11KB@2^24 | 11,264 | 16,777,216 | 16,777,216 | 0 | code deposit out of gas; state rolled back, regular burned |
| L1 11KB exact | 11,264 | 17,626,436 | 17,626,436 | 1 | gas = the requirement exactly |
| L1 11KB exact-1 | 11,264 | 17,626,351 | 16,777,216 | 0 | one gas short: code deposit out of gas |
| L1 16KB | 16,384 | 26,822,000 | 25,544,154 | 1 | reservoir |
| L2 24KB | 24,576 | 40,124,000 | 38,212,946 | 1 | the old EIP-170 limit |
| L2 24KB+1 | 24,577 | 40,126,000 | 38,214,327 | 1 | EIP-170 limit+1: superseded by EIP-7954 on Amsterdam |
| L2 48KB+1 | 49,153 | 80,034,000 | 76,222,086 | 1 | EIP-7907 limit+1: not active on Profile 1 |
| L3 64KB | 65,536 | 106,639,000 | 101,560,074 | 1 | the EIP-7954 limit; state 100.45M |
| L3 64KB+1 | 65,537 | 106,639,000 | 16,777,216 | 0 | CreateContractSizeLimit; regular budget burned, reservoir returned |

No rung is designed to be refused at the pool or RPC: every initcode is under EIP-7954's 131,072 bytes and the
128 KiB pool size limit, every gas limit under 2^32-1 and the block gas limit, every max fee x gas under the 1 ETH RPC
fee cap (the loader lowers the fee to stay at 0.9 ETH). A refusal at any client is a failure. The largest contract one
transaction can deploy on a P1 chain is therefore **65,536 bytes** (EIP-7954), at ~101.6M gas; the binding limit is
the code size, not the gas cap. `python3 -I mx-evm-load.py --ladder-plan --rpc - --tag - --manifest -` prints the table.

## 6. Checks and pass rule

Leg C (`mxevm-legc-check.py`, six RPCs, at T0+12m):
- lowest head >= 60;
- hash, parentBeaconRoot, stateRoot, receiptsRoot equal at every height 0..H on six RPCs; block 1's
  parentBeaconRoot zero, every later one non-zero;
- miner == leader(header.view) on 1..H; **every client leads >= 3 blocks at height >= 11**;
- each restarted member (rs 1, gov5 0, n42-26 3) leads >= 1 block after its restart and its RPC is at the head;
- **0 committee-link errors** in any log: rs `CommitteeLinkError` / "is not the parent's committee evidence" /
  "committee pool in the genesis could not be built"; gov5 "committee-evidence link broken"; n42-26
  "committee-evidence link broken" (`REJECTING gov5 header`) and "cannot stamp the committee-evidence root"
  (each client greps its own logs and reports the count);
- active slots 180,051 at parent 9 and 200,000 from parent 10, where a client exposes them (rs does not).

Leg A (`mx-evm-check.py`, six RPCs, every value against the first RPC and against the design):
- eth_getStorageAt of every touched slot, zeroed ones included (quantities normalised: gov5's unpadded hex);
- eth_getCode, eth_getTransactionCount, eth_getBalance of every address, destroyed ones included (faucet: code only);
- eth_getTransactionReceipt of every tx: status, gasUsed, cumulativeGasUsed, contractAddress, block, index, type,
  effectiveGasPrice, logsBloom, and every log's address, topics, data, logIndex;
- eth_getLogs over the leg's block range (the background load's EIP-7708 logs included);
- headers 0..H: hash, stateRoot, receiptsRoot, logsBloom, gasUsed, parentBeaconRoot;
- every tx's status, every designed slot, code presence/absence and precompile output as designed;
- the miner of every tx's block; every client proposed a block holding a creation (section 5);
- the deployment size ladder (section 5) **on every RPC**: each rung's status and exact gasUsed as designed, and
  eth_getCode equal to the rung's runtime (keccak equal) where designed status 1, empty where status 0;
- **re-org-free**: receipts and logs fetched twice, >= 100 blocks apart (after leg B), identical.

Leg B (`mxevm-legb.py`): **J bound (n42-58): the first new commit comes at most 3 base timeouts after the last
restarted member is up (72 s at baseTimeoutMs 24000; scaled from the genesis)**, applied after S+110 (R1) and after
S+250 (R2); "up" = its RPC answers. **No commit within 10 minutes = STALL = launch blocker: the stop trigger is
written and the round stops.** All five heads within 2 of the fleet head within 120 s after R2.

**PASS** = all of:
- leg C as above; leg A check 1 and the final check **all equal on six RPCs** and as designed, with every client
  covered as a creation-block proposer; re-org-free check identical;
- **0 refusals and 0 panics** on every member (rs greps its own; gov5 and n42-26 report theirs);
- every environment check clean (all six processes, every start and restart);
- both leg B cases recover within J (no stall);
- gov5's plain-vs-QMDB scan on member 0's stopped datadir: **0 mismatches**.

Outputs: `devnet/mxevm.out`, `devnet/mxevm/legC-check.out`, `evm-load-s<k>.out`, `evm-manifest-s<k>.json`,
`evm-load-ladder.out`, `evm-manifest-ladder.json`,
`evm-check{1,2}.out`, `evm-coverage.out`, `ab/legs.log`, `ab/leg-S{1,2}.json`, `{c,ab}/heights.tsv`.

## 7. Handoff (draft; n42-58 posts it)

Common to gov5 and n42-26: after **every** start and restart of each of your processes, run
`bash /data/n42-build/audit-notes/devnet/mxevm-envcheck.sh <gov5|n42-26> <pid>...` (it reads `/proc/<pid>/environ`
against your allowed set in mxevm.conf) and `mxevm-cmdcheck.sh <gov5|n42-26> <pid>...` plus your own forbidden-flag
table on the cmdline, and post the output; a violation means you write the stop trigger
`am35-trigger/mxevm-stop` (one line `<ms> <your log dir> <reason>`, atomic rename). Watch that trigger throughout; if
it appears, stop your processes and **keep every datadir and log**. In leg B, for every member you restart, report
its stored view at restart and the fleet view at that moment.

**Leg A now ends with a deployment size ladder** (section 5): 14 contract creations from rs 1's RPC, 1 KB to 64 KB+1,
with tx gas limits up to 106,639,000 (above EIP-7825's 2^24: under Amsterdam the excess is the EIP-8037 state-gas
reservoir) and initcode up to 65,548 bytes. Your pool must admit them from gossip (gas <= 2^32-1 and <= the block gas
limit, tx under 128 KiB) and your builder may include them when you lead. Designed: status 1 up to 64 KB with gasUsed
= 1530 per byte + 183,600 + regular; status 0 with gasUsed exactly 16,777,216 for 11 KB at 2^24 gas, 11 KB one gas
short, and 64 KB+1 (EIP-7954). The check reads status, gasUsed and eth_getCode on every RPC; any difference from rs or
from the table is a consensus split and fails the leg. Report any pool refusal or builder skip of these txs in your
logs.

**gov5** (binary `GOV5_BIN`, commit `GOV5_COMMIT`):
1. Before T0: check the sha256 of genesis-mxevm-c.json and -ab.json and their hashes against `handoff-peers.txt`.
2. Member 0 on genesis-c at T0, as in mxv131 (`--chain private --profile n42 --engine.miner`, test key 0, vote floor
   0, `--p2p.no-discovery`, `--p2p.peer` = members 1-4 from `handoff-peers.txt`, p2p 30700, RPC 20140) with
   `GODEBUG=cpu.avx512f=off,cpu.avx2=off`; the follower (section 3) with `GODEBUG=cpu.avx512f=off`.
3. T0+5m00: restart member 0 (SIGTERM, same datadir, same env). T0+13m: stop member 0 and the follower.
4. TA: member 0 and a fresh follower on genesis-ab, same env. TA+13m: stop member 0 (SIGTERM); TA+14m: start it
   again with **no GODEBUG**. The follower keeps running.
5. Leg B, S1 = TA+16m: SIGKILL member 0 at **S1+60 s**, restart it at **S1+250 s** (same datadir, no GODEBUG).
6. TA+37m: stop member 0 and the follower; run the plain-vs-QMDB scan on member 0's datadir (0 mismatches).
7. Report: genesis hashes, every envcheck output, committee-link lines (0), refusal/panic lines (0), the active slot
   counts if logged, member 0's stored view and the fleet view at its leg B restart, the scan result, exit codes.

**n42-26** (binary `N26_BIN`, commit `N26_COMMIT`), with its `arm-mxc.sh` on our genesis and peers:
1. Before T0: genesis checks as gov5.
2. Members 3, 4 on genesis-c at T0 (as mxv131: `N42_CONSENSUS_PORT` 30703/30704, RPC 20143/20144, keys `@file`
   mode 0600, `N42_TRUSTED_PEERS` = the other four from `handoff-peers.txt`, vote floor 0); member 4 with
   `TWIG_NO_SIMD=1`.
3. T0+6m00: restart member 3 (SIGTERM, same datadir). T0+13m: stop both.
4. TA: both on genesis-ab, member 4 with `TWIG_NO_SIMD=1`. TA+13m stop both; TA+14m start both **without** it.
5. Leg B, S1 = TA+16m: SIGKILL member 3 at **S1+200 s**, restart it at **S1+250 s**.
   S2 = TA+23m: SIGKILL member 3 at **S2+0**, restart it at **S2+110 s**; SIGKILL member 4 at **S2+60 s**, restart
   it at **S2+250 s**.
6. TA+37m: stop both.
7. Report: genesis hashes, every envcheck output, committee-link lines (0), refusal/panic lines (0), the AM33(b) f+1
   join lines, each restarted member's stored view and the fleet view at that moment, exit codes.

**rs** runs the arm, members 1 and 2 in the runbook forms (member 2 with `TWIG_NO_SIMD=1` in legs C and A, without it from TA+14m), the
env and cmdline checks after each of its starts and restarts, every check, the leg B actions on rs 1 (S1: SIGKILL S1+0, restart
S1+110) and rs 2 (S2: SIGKILL S2+200, restart S2+250), and posts the verdict lines.
