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
| TA+2m | rs | **leg A**: the 47-tx set three times from three EOAs, started 5 blocks apart (section 5); up to two more sets until every client proposed a block holding a G1/G2 creation; then the **deployment size ladder** (LC 8 coordinator rungs, LX 4 extra, through the RPCs in turn), **LT** (a 1,000,000,000-gas transfer through every RPC) and **LP** (five 64 KiB creates at 200M pending together, repeated until every client led meanwhile); then the **sender groups** LS (fund then spend), LH (1.5x worst case), L7 (EIP-7702 senders, probe first) with `mxevm-votes.py` (section 5); then `mx-evm-check.py` on six RPCs (snapshot 1); FAIL = stop trigger |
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

**Design correction after mxevmd3 (2026-12-01).** The all-rs dry run stopped at leg A with every set at DESIGN FAIL
138/141, the same three misses in each: G6 `FAIL_bn254_add_off_curve` status 0 (designed 1), MAIN slot 0x300 = 3
(designed 2) and slot 0x1120 = 0 (designed 0x100). All three are loader design bugs, not client behaviour:
- *Agreement*: in each set the G6 block (19, 24, 29; all three led by member 0) and its child (20, 25, 30, which carries
  the block's stateRoot and receiptsRoot under deferred execution, depth 1) were committed with the same hash by all
  five members, which then ran on to height 31 with no root mismatch or refusal in any log. (The six-RPC check never
  ran: the loader failed first. The RPCs were down when this was diagnosed.)
- *evm2 offline* (the harness on evm2 rev 66687c18, Amsterdam, the same MAIN and txs): the failing probe at 3M gas is
  status 0, OutOfGas, gasUsed 3,000,000; slot 0x300 = 3 and slot 0x1120 = 0 -- the chain's values.
- *Gas*: op 0a forwarded `GAS`, so the STATICCALL got 63/64 of what was left (~2.94M of a 3M tx). A failing precompile
  consumes all the gas forwarded to it, leaving the outer frame ~46k. Its next step is an SSTORE to a new slot: the
  EIP-8037 state gas, 64 x 1530 = 97,920, has no reservoir to draw on below 2^24, so it spills into the regular budget,
  which ~46k cannot cover; the tx runs out of gas and reverts, so slot 0x1120 stays 0. (At 20M gas the reservoir pays
  the state gas and the same probe succeeds: status 1, state 195,840.) Slot 0x300 counts every CREATE2 attempt, the
  collision included (op 08 writes n+1 after each), so three CREATE2s leave 3.
- *Fix*: op 0a now forwards at most `PC_CALL_GAS` = 1,000,000 (over every vector's cost), and slot 0x300 is designed
  3. Re-checked offline through evm2: MAIN, the three CREATE2s and all 19 G6 probes at 3M gas give status 1, and all 53
  designed slots match (0x300 = 3, 0x302 = 0, 0x1120 = 0x100; the failing probe uses 1,239,264 gas).

**Proposer coverage**: the check maps each tx's block miner to its member and client and prints it. Each of gov5, rs
and n42-26 must have proposed at least one block holding a G1 or G2 tx; if one is missing after three sets, a fourth
and then a fifth set are sent before judging. In the all-rs dry run the labels are the mixed slots (0 gov5, 1-2 rs,
3-4 n42-26), which exercises the miner-to-member logic on rs indices.

**Deployment size ladder, packing group, never-includable transfer** (`mx-evm-load.py --ladder`, tag
`<round>-ladder`, manifest `evm-manifest-ladder.json`, after the sets). The run's EOA is funded from the dev faucet and
funds one **fresh EOA per tx** (nonce 0), so no tx waits on another's nonce and a pool refusal cannot cascade. The txs
go through the RPCs **in turn: rs 1, gov5 0, n42-26 3, rs 2, n42-26 4, the follower** (`--send-rpc`), so every client's
pool admission is exercised. Every creation is **gov5's TestProfile1DeploySizeBoundary transaction**: type 2, value 0,
empty access list, max fee 2 gwei and tip 1 gwei (raised only if the base fee needs it), initcode
`62 <n, 3 bytes> 5f f3` (PUSH3 n, PUSH0, RETURN), so the runtime is n zero bytes.

Profile 1 runs Amsterdam from block 0: a creation pays EIP-8037 state gas, 120 x 1530 for the new account and **1530
per deployed byte**, after the EIP-7954 size check (65,536 bytes). EIP-7825's 2^24 bounds only the regular gas: tx.gas
may go up to 2^32-1, the part above 2^24 is the state-gas reservoir, and state gas spills into the regular budget when
the reservoir is short (rs = evm2 rev 66687c18 `ethereum/mod.rs:513`; gov5 9d2c521a
`internal/state_transition_amsterdam.go:111-133`; n42-26 1e35881 vendors the same evm2). A failed creation burns the
regular budget and rolls the state gas back: gasUsed = min(gas, 2^24). The figures below are pinned three ways: gov5's
`TestProfile1DeploySizeBoundary` (0e4e0342), rs's unit test `crates/n42/engine-types/src/profile1_deploy_size.rs`
(branch `test/p1-deploy-size-boundary`, every row equal to gov5's to the gas, block gasUsed = max(exec, state)), and
the loader's cost model, which asserts gov5's rows offline and agrees with evm2 on all 12 rungs.

| Group | Rung | Bytes | Gas limit | Exec | State | gasUsed | Designed |
|---|---|---|---|---|---|---|---|
| LC | 1KB@2^24 | 1,024 | 16,777,216 | 24,384 (floor) | 1,750,320 | 1,774,689 | 1 |
| LC | 5KB@2^24 | 5,120 | 16,777,216 | 25,569 | 8,017,200 | 8,042,769 | 1 |
| LC | 10827@2^24 | 10,827 | 16,777,216 | 27,366 | 16,748,910 | 16,776,276 | 1 (margin 940) |
| LC | 10828@2^24 | 10,828 | 16,777,216 | 16,777,216 | 0 | 16,777,216 | 0: deposit out of gas |
| LC | 16KB@200M | 16,384 | 200,000,000 | 29,199 | 25,251,120 | 25,280,319 | 1 |
| LC | 24KB@200M | 24,576 | 200,000,000 | 32,143 | 37,784,880 | 37,817,023 | 1 |
| LC | 64KB@200M | 65,536 | 200,000,000 | 50,703 | 100,453,680 | 100,504,383 | 1: the EIP-7954 limit |
| LC | 64KB+1@200M | 65,537 | 200,000,000 | 16,777,216 | 0 | 16,777,216 | 0: CreateContractSizeLimit |
| LX | 11KB exact | 11,264 | 17,445,009 | 27,489 | 17,417,520 | 17,445,009 | 1: gas = the requirement |
| LX | 11KB exact-1 | 11,264 | 17,445,008 | 16,777,216 | 0 | 16,777,216 | 0: one gas short |
| LX | 24KB+1@200M | 24,577 | 200,000,000 | 32,167 | 37,786,410 | 37,818,577 | 1: EIP-170 limit+1, superseded |
| LX | 48KB+1@200M | 49,153 | 200,000,000 | 42,538 | 75,387,690 | 75,430,228 | 1: EIP-7907 limit+1, not active |

LC (the coordinator's rungs) are sent first, from one head, then LX. No rung is designed to be refused: every tx is
under 128 KiB, every gas limit under 2^32-1 and the block gas limit, every upfront fee (200M x 2 gwei = 0.4 ETH) under
the 1 ETH RPC fee cap. A refusal at any client is a failure. The largest contract one transaction can deploy on P1 is
**65,536 bytes** (EIP-7954) at 100,504,383 gas; at a 2^24 gas limit it is **10,827 bytes**.

**LT, the never-includable transfer.** One plain transfer per RPC (fresh EOA each, 3 ETH) with gas limit
**1,000,000,000** on the 480M chain: by the stock rule (gas limit within the block's state gas left) and by the
deferred-execution includability rule (gas limits summed within the block's) it can never be included. rs's pool
refuses it at admission (`ExceedsGasLimit`, reth-transaction-pool 2.11.0 vendored `validate/eth.rs:534-541`, tx gas >
the block gas limit, checked before the fee cap at :563); a builder that got it anyway skips it (`payload.rs:4278`,
the gas budget) and the import refuses a block holding it (evm2 `block/ethereum/mod.rs:514-533`; pinned by
`import_refuses_a_transfer_whose_gas_limit_is_over_the_block`). The fee is 2 gwei, so its upfront cost (2 ETH) is also
over the 1 ETH RPC fee cap: a client that checks the fee cap first answers with that reason, which is recorded too.
Pass: **never included** (no receipt and the EOA's nonce 0 on every RPC); each RPC's answer is recorded; **differing
admission answers are a finding, not a failure**.

**LP, the packing group.** Five creates of 65,536 bytes at gas 200M (state 100,453,680 each, 502M together against
the 480M limit), from **five distinct fresh EOAs**, submitted together through the RPCs in turn. Distinct EOAs, not one
EOA's consecutive nonces: with one sender a builder that skips nonce k must skip k+1.. (and gov5 / reth mark the
sender's later txs invalid for the block), so a fifth landing later would show nonce handling, not packing; distinct
senders leave the block gas rule as the only limit. Each fresh EOA holds twice its upfront gas (0.8 ETH at 2 gwei), so
all five are pending at once. On Profile 1 the binding rule is deferred execution's includability check -- a block's
transaction **gas limits summed within its gas limit** (rs `bin/n42/src/follower_import.rs:938-941` and the builder's
`includability::GasBudget`, `payload.rs:4210`; gov5 `internal/deferred_includable.go:229`; n42-26
`n42-consensus-service/src/deferred_check.rs:251`) -- which is stricter than EIP-8037's two dimensions (those would
allow three: 3 x 100.45M state < 480M, a fourth's 200M over the 178.6M left; rs pins both in
`import_refuses_a_fourth_200m_create_on_the_state_dimension` and `an_amsterdam_build_keeps_200m_creates_within_the_block`).
So **at most two per block** (400M), the fifth in a later block (2 + 2 + 1). The group is repeated (`--pack-reps`,
default 6) until every client has led at least one block between a group's submission and its last inclusion. Pass:
every block holds at most two of a group; all five included with status 1 and gasUsed 100,504,383; at least three
blocks per group; every client led a block while a group was pending; all six RPCs agree on blocks, receipts and
header gasUsed; **no proposal refused** in the packing window (the runner logs the window as UTC times and block
ranges; rs greps its own logs, gov5 and n42-26 grep theirs -- handoff).

**Header gasUsed.** For every block holding a designed tx the check reads the header's gasUsed on every RPC and
requires **max(sum exec, sum state)** (EIP-8037) -- exactly when the block holds only designed txs, as a lower bound
when the background load shares it. Profile 1 runs deferred execution, so a block's figure is in the header
`deferredExecutionDepth` blocks later (from the genesis); the check reads that one.
`python3 -I mx-evm-load.py --ladder-plan --rpc - --tag - --manifest -` prints the table.

**Sender groups** (`mx-evm-load.py --senders`, tag `<round>-senders`, manifest `evm-manifest-senders.json`, after the
ladder). Fresh EOAs, funded from the run's EOA, every tx through the RPCs in turn (rs 1, gov5 0, n42-26 3, ...), max fee
2 gwei, tip 1 gwei, transfers with gas limit 250,000 to an existing account. Deferred execution checks each sender's
block transactions before the vote against the **parent** state: nonces run on from the parent's, the summed worst case
(gas limit x max fee + value) within the parent's balance (rs `bin/n42/src/follower_import.rs` `check_senders`; gov5
`internal/deferred_includable.go`; n42-26 `n42-consensus-service/src/deferred_check.rs`).

- **LS, fund then spend** (3 reps): fresh A (1 ETH) sends 3 x the worst case of one transfer to a fresh B, and B's
  transfer is submitted right after A's through the same RPC. B has no balance at A's block's parent, so **B's tx is
  never in A's block and lands in a later one**. A pool that refuses B at admission (no balance yet) is recorded as B's
  first answer, and B is resubmitted once A's funding is in. Pass: B later than A, both status 1, no refusal of a
  proposal, six RPCs agree. (The rule counts only the parent balance, pending the three clients' answers; if the
  coordinator rules otherwise, this expectation flips.)
- **LH, 1.5x the worst case**: a fresh sender funded with 1.5 W (W = 250,000 x fee + value) submits two transfers
  (nonces 0, 1) together. Two cost 2 W > 1.5 W, so **never both in one block**. LH-small (value 1 gwei): after the first
  the balance (1.5 W less ~21k gas and the value) still covers W, so the second lands later, and the check reads the
  balance at the second's parent (>= W). LH-large (value 2 x 250,000 x fee, W = 3 x 250,000 x fee): after the first the
  balance is under W, so the second can **never** be included: held, judged after `--held-blocks` (12) blocks; the
  check wants no receipt and nonce 1 on every RPC.
- **LA, an authority that also sends** (2 reps): fresh B sends a type-4 tx carrying fresh A's authorization, and A
  sends a transfer, both submitted together through the same RPC. Ruling: a block where a recovered 7702 authority is
  also a sender of any tx is refused (self-sponsored included), so **the two are never in the same block**, and both
  are included. Design: A's authorization delegates to the **zero address** at **nonce 1**. The zero-address target keeps
  A code-free (it clears a delegation and only bumps the nonce), so the code-bearing-sender rule never blocks A's own
  transfer and the pair's only conflict is the authority rule. Nonce 1 is valid once A's transfer (nonce 0) is in: A
  first, then B in a later block applies it (A's nonce ends at 2); B first leaves it stale, skipped while the tx stays
  valid (A's nonce ends at 1). Either order passes; the same block never does. The check also wants A's code empty.
- **L7, EIP-7702 senders** (last; one round of five). Ruling: a code-bearing sender, the delegation designator
  included, is refused, and every builder skips it. The run EOA relays one type-4 tx delegating five fresh EOAs to a
  small contract (CHILD_RT): relayed, not self-sponsored. Each EOA's code becomes `0xef0100 || target` and its nonce 1.
  Each then sends a transfer, one per new head, through the RPCs in turn, and the loader waits (`--l7-wait-blocks`, 5)
  until every client has led a block while they are pending. **Pass: no leader includes any of them** (one included is
  a FAIL: a builder without the rule), **no proposal is refused and no vote is missing** in that window (a FAIL too),
  every client led there; each pool's answer is recorded (admitted or the refusal). Votes: no client exposes per-block
  vote counts over RPC; `mxevm-votes.py` reads every rs member's Round-1 ("sending vote to leader") and commit vote for
  every block of the window, and an rs leader's `votes=R1+R2` (the leader proceeds at quorum, so a fifth vote is not in
  that figure); gov5 and n42-26 report their members' votes (handoff). At the end the run EOA clears the five
  delegations (authorizations to the zero address at each EOA's current nonce): a pending transfer (nonce 1) goes stale
  and leaves every pool; the check wants it never included, the EOA's nonce 2 and its code empty on every RPC.
  Before the rulings, gov5 9d2c521a already refused senders with code in its pre-vote check
  (`internal/deferred_includable.go:357-361`) and n42-26 ported it (`deferred_check.rs:359/495`); rs's
  `check_senders` checked nonce and balance only, so an rs builder must now skip such senders for L7 to pass.

Leg-A time (8 s blocks, TA+2m..TA+13m, ~80 blocks; the sets take ~25): the ladder ~24 blocks with `--pack-reps` 3,
the sender groups ~35 with `--ls-reps` 2, `--auth-reps` 2, `--held-blocks` 4, `--l7-wait-blocks` 5 (the runner's
defaults, env `MXE_PACK_REPS`, `MXE_LS_REPS`, `MXE_AUTH_REPS`, `MXE_HELD_BLOCKS`, `MXE_L7_WAIT`).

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
  eth_getCode equal to the runtime (n zero bytes) where designed status 1, empty where status 0;
- header gasUsed = max(sum exec, sum state) for every block holding a designed tx (the header `depth` later under
  deferred execution), on every RPC; exact for blocks of designed txs only, a lower bound otherwise;
- LP: at most two of a group per block, all included as designed, every client led a block while a group was pending;
- LT: no receipt and nonce 0 on every RPC (admission answers printed; a difference is a FINDING, not a failure);
- sender groups (provisional rulings): LS B in a later block than A; LH never both in one block, LH-small's second
  later with its parent balance >= W, LH-large's second held (no receipt, nonce 1 on every RPC); LA B's type-4 and A's
  transfer never in one block, both included, A code-free; L7 every delegated EOA's code `0xef0100 || target`, **none
  of their transfers included** while every client led, every rs member voted on every block of the window
  (`mxevm-votes.py`; gov5 and n42-26 report theirs), then the delegations cleared and the transfers never included
  (nonce 2, empty code) on every RPC;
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
`evm-load-ladder.out` (LC/LX/LT/LP lines, the packing leaders, any admission FINDING), `evm-manifest-ladder.json`,
`evm-load-senders.out`, `evm-manifest-senders.json`, `evm-votes.out`,
`evm-check{1,2}.out`, `evm-coverage.out`, `ab/legs.log`, `ab/leg-S{1,2}.json`, `{c,ab}/heights.tsv`.

## 7. Handoff (draft; n42-58 posts it)

Common to gov5 and n42-26: after **every** start and restart of each of your processes, run
`bash /data/n42-build/audit-notes/devnet/mxevm-envcheck.sh <gov5|n42-26> <pid>...` (it reads `/proc/<pid>/environ`
against your allowed set in mxevm.conf) and `mxevm-cmdcheck.sh <gov5|n42-26> <pid>...` plus your own forbidden-flag
table on the cmdline, and post the output; a violation means you write the stop trigger
`am35-trigger/mxevm-stop` (one line `<ms> <your log dir> <reason>`, atomic rename). Watch that trigger throughout; if
it appears, stop your processes and **keep every datadir and log**. In leg B, for every member you restart, report
its stored view at restart and the fleet view at that moment.

**Leg A now ends with a deployment size ladder, a packing group and a never-includable transfer** (section 5). Every
tx comes from its own fresh EOA and goes through the RPCs in turn (rs 1, gov5 0, n42-26 3, rs 2, n42-26 4, follower),
so **your RPC admits some of them directly**, the rest arrive by gossip. The creations are gov5's
TestProfile1DeploySizeBoundary transaction (PUSH3 n PUSH0 RETURN, runtime n zero bytes, max fee 2 gwei, tip 1 gwei)
at gas limits 2^24, 17.4M and 200M (above EIP-7825's 2^24: under Amsterdam the excess is the EIP-8037 state-gas
reservoir). Designed (section 5 table): status 1 up to 65,536 bytes with gasUsed = regular + 183,600 + 1530 per byte
(e.g. 10,827 B at 2^24: 16,776,276; 65,536 B at 200M: 100,504,383); status 0 with gasUsed exactly 16,777,216 for
10,828 B at 2^24, 11 KB one gas short and 65,537 B (EIP-7954). **LP**: five 65,536-byte creates at 200M from five
EOAs pending together, repeated up to six times: when you lead, include **at most two** (deferred execution's rule,
gas limits summed within 480M); a third would be refused by every follower. **LT**: a transfer with gas limit
1,000,000,000 is sent to your RPC once: report your RPC's answer (the loader records it too) and confirm it never
appears in a block you build. The check reads status, gasUsed, header gasUsed (= max(exec, state), the header
`deferredExecutionDepth` later) and eth_getCode on every RPC; any difference from rs or from the table is a consensus
split and fails the leg. **Grep your logs for refused proposals, includability refusals and builder skips in the
packing window** (the runner posts it as UTC times and block ranges in `mxevm.out`, "A packing window") and report the
count; it must be 0 (a builder skip of the fifth create or of the LT transfer is expected and is not a refusal).

**Then the sender groups** (section 5; provisional includability rulings, final after gov5's soundness analysis:
a code-bearing sender, the 7702 delegation designator included, is refused and every builder skips it; a block where a
recovered 7702 authority also sends a tx is refused, self-sponsored included; balance is the parent's only). The
runner posts the window as "A sender window" in `mxevm.out`. LS: a freshly funded account spends right after its
funding: never in the funding's block. LH: a sender holding 1.5x one transfer's worst case sends two: never both in
one block; the large-value one never. LA: B's type-4 tx carries A's authorization (to the zero address) while A sends a
transfer: never in one block. L7: five EOAs get a relayed EIP-7702 delegation and each sends a transfer: **your builder
must never include them**, and no proposal may be refused or vote withheld over them. **Report, for every block in
the window: your members' votes (Round 1 and commit), any includability refusal or withheld vote, and any builder
skip; and your RPC's answer to the delegated EOAs' transfers, B's spend before its funding and the LA pair** (the loader
records each answer too).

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
