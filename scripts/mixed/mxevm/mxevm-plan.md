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
| `genesis-mxevm-ab.json` | A, B | TA = T0 + 14 min | as e9i (rampBlocks 1,000,000) |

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

## 4. Timeline (T0 = genesis-c timestamp; TA = T0 + 14 min = genesis-ab timestamp)

| Time | Who | What |
|---|---|---|
| T0-12m | rs | arm (cut both geneses, init rs, peers); post `handoff-peers.txt` |
| T0-60s | rs | port check |
| T0 | gov5, n42-26 | start members 0, 3, 4 and the follower on genesis-c (fallback env) |
| T0+10s | rs | rs 1, 2 up on genesis-c (fallback env on 2) |
| T0+4m00 | rs | **restart rs 1** (SIGTERM, same datadir, up) |
| T0+5m00 | gov5 | **restart gov5 0** (SIGTERM, same datadir) |
| T0+6m00 | n42-26 | **restart n42-26 3** (SIGTERM, same datadir) |
| T0+10m | rs | **leg C check** (below); FAIL = trigger `am35-trigger/mxevm-stop` |
| T0+11m | all | stop leg-C members and the follower (SIGTERM) |
| TA | gov5, n42-26 | start 0, 3, 4 and a fresh follower on genesis-ab (fallback env) |
| TA+10s | rs | rs 1, 2 up on genesis-ab (fallback env on 2) |
| TA+1m | rs | background plain transfers `MXE_BG_RATE` = 10 tx/s over the five RPCs (mx-load.sh) to TA+28m |
| TA+2m | rs | **leg A** loader `mx-evm-load.py` through rs 1's RPC; then `mx-evm-check.py` on six RPCs (snapshot 1); FAIL = stop trigger |
| TA+13m | all | stop every member (SIGTERM, datadirs kept); the follower keeps running |
| TA+14m | all | restart every member **without fallback env** |
| TA+16m | all | **leg B case S1**: X1 = rs 1, X2 = gov5 0, X3 = n42-26 3 (schedule below) |
| TA+22m | all | **leg B case S2**: X1 = n42-26 3, X2 = n42-26 4, X3 = rs 2 (both n42-26 members + one other) |
| TA+28m | rs | background load stopped; wait for head >= snapshot-1 head + 100 (cap TA+34m) |
| then | rs | `mx-evm-check.py --against snapshot 1` on six RPCs (re-org-free + full compare, headers 0..H) |
| TA+35m | all | stop every member and the follower (SIGTERM); **gov5 runs its plain-vs-QMDB scan on member 0's stopped datadir** |

Expected duration: **~50 min** from T0 (49 min to the last stop) plus gov5's scan; arm 12 min before T0.

**Leg B schedule** (from the case start S; each client acts on its own members, SIGKILL, datadirs and journals kept,
no vote floor):

| S+ | Action | Live | State |
|---|---|---|---|
| 0 | SIGKILL X1 | 4 | the fleet commits; X1 keeps v1 |
| 60 | SIGKILL X2 | 3 | no quorum (q = n - f = 4): stall; X2 at v2 |
| 70 | restart X1 (stored v1) | 4 | **R1**: X1 must join for commits to resume |
| 150 | SIGKILL X3 | 3 | stall again; X3 at v3 > v2 |
| 160 | restart X2 (v2) and X3 (v3) | 5 | **R2**: X2 restores quorum; three members came back at three different views |

## 5. Leg A workload (`mx-evm-load.py`, one derived EOA, one RPC, nonce order)

EOA `keccak("n42-mxevm-eoa-<round>-0")`, funded once (50 ETH) from the genesis dev faucet (the published qs test
key, load_core.py's default). Gas 3,000,000 per tx (creation >= 210,000 under EIP-8037: the chain is Amsterdam),
except the designed out-of-gas cases. Groups: G1 creation + same-block storage edits (rewrite 1, add 4, clear 2,
set-then-clear 6); G2 CREATE2 child A, the colliding CREATE2, CREATE2 child B with a storage constructor, a top-level
creation that SELFDESTRUCTs in its initcode, MAIN CREATE2s child C and SELFDESTRUCTs it in the same tx (EIP-6780);
G3 value in; G4 child B SELFDESTRUCT in a later tx, child A SELFDESTRUCT to itself (EIP-8246); G5 LOG0-LOG4, a log in
a reverted sub-call, a top-level LOG + REVERT; G6 every precompile 0x01-0x11 and 0x100 (P256VERIFY, Osaka) with
known outputs + one failing call; G7 nested calls depth 8, top-level out of gas, inner out of gas, a creation out of
gas; G8 creating and non-creating transfers, a creation and a call in one block. 47 txs; the manifest
(`mxevm/ab/../evm-manifest.json`) lists every tx, contract, child, touched slot and the designed outcome.

## 6. Checks and pass rule

Leg C (`mxevm-legc-check.py`, six RPCs, at T0+10m):
- lowest head >= 60;
- hash, parentBeaconRoot, stateRoot, receiptsRoot equal at every height 0..H on six RPCs; block 1's
  parentBeaconRoot zero, every later one non-zero;
- miner == leader(header.view) on 1..H; **every client leads >= 3 blocks at height >= 11**;
- each restarted member (rs 1, gov5 0, n42-26 3) leads >= 1 block after its restart and its RPC is at the head;
- **0 committee-link errors** in any log: rs `CommitteeLinkError` / "is not the parent's committee evidence" /
  "committee pool in the genesis could not be built"; gov5 "committee-evidence link broken"; n42-26
  "committee-evidence link broken" (`REJECTING gov5 header`) and "cannot stamp the committee-evidence root"
  (each client greps its own logs and reports the count);
- active slots 180,051 at parent 9 and 200,000 from parent 10, where a client exposes them.

Leg A (`mx-evm-check.py`, six RPCs, every value against the first RPC and against the design):
- eth_getStorageAt of every touched slot, zeroed ones included (quantities normalised: gov5's unpadded hex);
- eth_getCode, eth_getTransactionCount, eth_getBalance of every address, destroyed ones included (faucet: code only);
- eth_getTransactionReceipt of every tx: status, gasUsed, cumulativeGasUsed, contractAddress, block, index, type,
  effectiveGasPrice, logsBloom, and every log's address, topics, data, logIndex;
- eth_getLogs over the leg's block range (the background load's EIP-7708 logs included);
- headers 0..H: hash, stateRoot, receiptsRoot, logsBloom, gasUsed, parentBeaconRoot;
- every tx's status, every designed slot, code presence/absence and precompile output as designed;
- **re-org-free**: receipts and logs fetched twice, >= 100 blocks apart (after leg B), identical.

Leg B (`mxevm-legb.py`): **J bound (n42-58): the first new commit comes at most 3 base timeouts after the last
restarted member is up (72 s at baseTimeoutMs 24000; scaled from the genesis)**, applied at R1 and at R2; "up" = its
RPC answers. **No commit within 10 minutes = STALL = launch blocker; the round stops.** All five heads within 2 of
the fleet head within 120 s after R2. Each client reports its members' restored views (rs: "restored view=N").

**PASS** = all of:
- leg C as above; leg A check 1 and the final check **all equal on six RPCs** and as designed; re-org-free check
  identical;
- **0 refusals and 0 panics** on every member (rs greps its own; gov5 and n42-26 report theirs);
- both leg B cases recover within J (no stall);
- gov5's plain-vs-QMDB scan on member 0's stopped datadir: **0 mismatches**.

Outputs: `devnet/mxevm.out`, `devnet/mxevm/legC-check.out`, `evm-load.out`, `evm-manifest.json`, `evm-check{1,2}.out`,
`ab/legs.log`, `ab/leg-S{1,2}.json`, `{c,ab}/heights.tsv`.

## 7. Handoff (draft; n42-58 posts it)

**gov5** (binary `GOV5_BIN`, commit `GOV5_COMMIT`):
1. Before T0: check the sha256 of genesis-mxevm-c.json and -ab.json and their hashes against `handoff-peers.txt`.
2. Member 0 on genesis-c at T0, as in mxv131 (`--chain private --profile n42 --engine.miner`, test key 0, vote floor
   0, `--p2p.no-discovery`, `--p2p.peer` = members 1-4 from `handoff-peers.txt`, p2p 30700, RPC 20140) with
   `GODEBUG=cpu.avx512f=off,cpu.avx2=off`; the follower (section 3) with `GODEBUG=cpu.avx512f=off`.
3. T0+5m00: restart member 0 (SIGTERM, same datadir, same env). T0+11m: stop member 0 and the follower.
4. TA: member 0 and a fresh follower on genesis-ab, same env. TA+13m: stop member 0 (SIGTERM); TA+14m: start it
   again with **no GODEBUG**. The follower keeps running.
5. Leg B, S1 = TA+16m: SIGKILL member 0 at **S1+60 s**, restart it at **S1+160 s** (same datadir, no GODEBUG).
6. Watch `am35-trigger/mxevm-stop`: if it appears, stop everything and report.
7. TA+35m: stop member 0 and the follower; run the plain-vs-QMDB scan on member 0's datadir (0 mismatches).
8. Report: genesis hashes, committee-link lines (0), refusal/panic lines (0), the active slot counts if logged,
   member 0's restored views in leg B, the scan result, exit codes of every stop.

**n42-26** (binary `N26_BIN`, commit `N26_COMMIT`), with its `arm-mxc.sh` on our genesis and peers:
1. Before T0: genesis checks as gov5.
2. Members 3, 4 on genesis-c at T0 (as mxv131: `N42_CONSENSUS_PORT` 30703/30704, RPC 20143/20144, keys `@file`
   mode 0600, `N42_TRUSTED_PEERS` = the other four from `handoff-peers.txt`, vote floor 0); member 4 with
   `TWIG_NO_SIMD=1`.
3. T0+6m00: restart member 3 (SIGTERM, same datadir). T0+11m: stop both.
4. TA: both on genesis-ab, member 4 with `TWIG_NO_SIMD=1`. TA+13m stop both; TA+14m start both **without** it.
5. Leg B: S1 = TA+16m: SIGKILL member 3 at **S1+150 s**, restart it at **S1+160 s**. S2 = TA+22m: SIGKILL member 3
   at **S2+0**, restart at **S2+70 s**; SIGKILL member 4 at **S2+60 s**, restart at **S2+160 s**.
6. Watch `am35-trigger/mxevm-stop`. TA+35m: stop both.
7. Report: genesis hashes, committee-link lines (0), refusal/panic lines (0), the AM33(b) f+1 join lines and restored
   views in leg B, exit codes.

**rs** runs members 1, 2 (member 2 with `TWIG_NO_SIMD=1` in legs C and A, without it from TA+14m), the arm, every check, the
leg B kills of rs 1 (S1+0, restart S1+70) and rs 2 (S2+150, restart S2+160), and posts the verdict lines.
