# v1.3 closing matrix: D-catchup then B7 (rs host plan, 2026-11-29)

Scope: MIXED_PRODUCTION_STATUS.md "v1.3 scope freeze", "Matrix to close v1.3": D-catchup and one B7 round on
chain 1144 with an AM39 genesis. Both run back to back after mxa1dep. Nothing is armed yet. Arm commands
are at the end of each section.

## Schedule (EST, 2026-11-29)

| Round | T0 epoch | T0 | Runs until (incl. teardown) | Lock |
|---|---|---|---|---|
| mxa1dep (running/armed by others) | 1795971600 | 12:00 | ~13:00 | devnet/.round.lock |
| **mxdcu** (D-catchup) | **1795976100** | **13:15** | ~14:35 (headers T0+73 m, tx check <= 15 m, 3 m teardown) | same |
| **mxb7** (B7-gov5) | **1795981800** | **14:50** | ~16:00 (headers T0+62 m, tx check, 3 m teardown) | same |

Both have a 15 min gap after the previous round's expected end. Each runner waits for the round lock and
**aborts if it gets the lock later than T0+60 s** (the genesis would be stale). If mxa1dep or mxdcu overruns, re-cut
with a new T0 and re-post. Both runners also wait until T0 for their own ports to be free, and abort if they are still busy.

Common to both: rs members pinned to `P1_CPUS=192-226,228-255` (99/227 faulty, never used). /data needs at least 60 GB free.
Load is `mx-load.sh`: 30 tx/s sharded, 8 disjoint senders per RPC. Heights of every RPC are sampled every 2 s
(`heights.tsv`). At the end the runner does: rs headers, then
`txhash-check.py <all RPCs> --to H` (logs the "txhash: N/N on all members" line and the rc), then `HEADERS_DONE`, then `mx-metrics.py`,
the requestsHash check, `mx-heights-report.py` (down windows, rejoin catch-up and fleet-head gaps), and down.
Last, it deletes the rs members' `el/` and `consensus/` datadirs. Logs, TSVs and headers are kept.
The tx check runs **before** HEADERS_DONE because it needs every member's RPC, so gov5 and n42-26 must keep their RPCs up until HEADERS_DONE appears.

## Round 1: mxdcu, D-catchup (v1.3 item 16)

Definition (mixed-matrix-plan.md "D-catchup"): a genesis like mxd1's, with five validators and epochLength 20,
and the same layout as mxd1. One member of each client in turn (rs 2, gov5 0, n42-26 4), one at a time, at least
3 boundaries apart. Each is stopped, its datadir wiped (keys kept), and held down until the chain has passed at
least 2 epoch boundaries beyond its last height. It is then restarted and rejoins from genesis by range.
Pre-req: n42-26's fix for item 16(b) ("validator set for epoch not in history"); PR #74, the catch-up pipeline, is merged.

Layout (ports as mx-run.sh: p2p 30700+i, EL RPC 20140+i; n42-26 also 30710+i/20150+i/19700+i):

| member | client | peer id |
|---|---|---|
| 0 | gov5 | 16Uiu2HAmHzBkRq62mG95vsjKMuYQBezZCtjPXYWUoyVxMxi71aB3 |
| 1 | rs | 16Uiu2HAmBi6RLpP1KR3UXvHT27C124oBbSCCQTSmMTywrJGaYStA |
| 2 | rs | 16Uiu2HAmDgfa55JN7HKhT555VPtYoFFVZNGb41TnWBN71EVAaSSo |
| 3 | n42-26 | 12D3KooWF6JuH3LLjYTBfXx6J5M95zDWewcAE3miBa5T5hWq5GP6 |
| 4 | n42-26 | 12D3KooWRnqrRzGw5moykvtJqE1j8SALva6Eotm8exhaL4PNcg44 |

Genesis: `/data/blockchain/wr-logs/qs-scratch/profile1/gate6/genesis-mxdcu.json` (mx-genesis.py --epoch 20; chain 1144,
8282 predeploys, no alloc storage). It has no AM39 digest, like mxd1. If the round moves onto AM39 binaries,
it needs an AM39 cut first (see "Open points").

Timeline (T0 = 13:15):

| T0+ | Who | Action |
|---|---|---|
| 10 s | all | members up (gov5 0, n42-26 3/4 at T0 as usual; rs 1/2 at T0+10 s) |
| 60 s | rs | sharded load 30 tx/s to T0+71 m |
| 8 m (13:23) | rs | SIGKILL member 2, wipe `m2/el` + `m2/consensus`, EL re-init from genesis |
| >= 20 m (13:35) | rs | restart 2 once the fleet head is >= 2 boundaries past its last height (cap T0+25 m). With AM43: `--consensus.vote-floor <fleet view>` |
| 29 m (13:44) | gov5 | SIGKILL member 0, wipe its datadir (keys kept) |
| 41 m (13:56) | gov5 | restart 0 from genesis (after checking the fleet head is >= 2 boundaries past its last height; at the latest T0+44 m) |
| 50 m (14:05) | n42-26 | SIGKILL member 4, wipe its datadir (keys kept) |
| 62 m (14:17) | n42-26 | restart 4 from genesis (same check; at the latest T0+65 m) |
| 73 m (14:28) | rs | headers 0..H, tx check, then HEADERS_DONE; gov5 and n42-26 dump their headers and go down |

Why 12 min down: with one of five members down, every fifth view times out (24 s + 8 s), so a block takes 16 s on average.
Two boundaries need up to 40 blocks, which is about 640 s. 12 min gives about 45 blocks.
From one restart to the next kill is about 9 min, or about 65 blocks: at least 3 boundaries.

Pass, per rejoiner:
- It reaches the fleet head: from `mx-heights-report.py`, own height >= the others' max - 1. The time from restart to head is logged
  (gate 4c's catch-up was 13-30 s; anything over 300 s gets flagged in the verdict).
- First vote within the stall bound counted from the restart, where "measured restart" is restart -> head.
  So head -> first vote <= one base timeout + one slot = 24 + 8 = 32 s. With AM43, the operator floor (fleet view at
  restart) adds at most one view.
- Zero "validator set unavailable" / "validator set for epoch not in history" / refused-QC lines on any member.
- Logged per member: blocks pulled, pull time, boundaries crossed, restart -> head, head -> first vote.
  The rs runner logs these for member 2 (`profile1-round.sh catchup 2` + the report). gov5 and n42-26 report theirs from their logs.
Pass, per round: no fleet-head gap over 32 s (+2 s sampling) while a member is down, because one of five down is the no-stall case.
Headers 0..H equal on all five. txhash N/N on all five. requestsHash = sha256("") on 1..H. 0 refusals.

Arm (rs, after mxa1dep's runner is armed):
```
bash /data/n42-build/audit-notes/devnet/mx-arm-dcu.sh mxdcu 1795976100      # DCU_BIN defaults to bin-mx
```

## Round 2: mxb7, B7 on chain 1144 with an AM39 genesis

Layout **B7-gov5** (bprep/LAYOUTS.md). It is the plan's B1 shape (3 gov5 / 2 rs / 2 n42-26), n = 7, f = 2, quorum 5.
Ports for all members: p2p 30700+i, EL RPC 20140+i. n42-26 extras: 30710+i, 20150+i, 19700+i. gov5 extras: 21140+i, 6210+i.
rs extras: 31700+i, 20340+i, 20440+i.

| member | client | peer id |
|---|---|---|
| 0 | gov5 | (gov5 posts; 16Uiu2HAmHzBk... in past rounds) |
| 1 | gov5 | (gov5 posts; 16Uiu2HAkzAb... was gov5 node1 in e9i) |
| 2 | gov5 | (gov5 posts) |
| 3 | rs | 16Uiu2HAmRE2RnW3JZyzywgVvhkVLC3wb9FYrnyNH7szsgrGDtr11 |
| 4 | rs | 16Uiu2HAm4jUkbgZLGZ81aLqybZGSSYKvaBcpFtyWeGQX17Adsxbx |
| 5 | n42-26 | (n42-26 posts) |
| 6 | n42-26 | (n42-26 posts) |

The rs arm refuses until `bprep/peers-b7.txt` has lines `<member> <peer id>` for 0, 1, 2, 5 and 6.

Genesis: bprep/genesis-b7-am39.json (chain 1144, 7 validators, epochLength 10800, extraData = configDigest
0xba96a649…810e), copied to `gate6/genesis-mxb7.json` with timestamp = T0. Checked on 11-29: the configDigest covers
only `config`, so changing the timestamp leaves it unchanged (p1-config-digest.py on a copy with a new timestamp: same digest, `--check`
passes). The arm still recomputes the digest before and after, rewrites extraData only if it changed, and refuses a copy that fails `--check`.

rs binary: `B7_BIN` (default /data/n42-build/bin-main-20261129, the merge build in progress; the directory is empty
right now). The arm and the runner refuse with "B7 needs an AM39-capable rs build" while it is missing.
AM43 vote floor: rs passes `--consensus.vote-floor 0` only if `h2_validator --help` lists the flag (bin-mx does
not). gov5: `--consensus.vote-floor 0`. n42-26: env `N42_CONSENSUS_VOTE_FLOOR=0`.

Kill plan (LAYOUTS.md, approved by n42-58). Every kill is a SIGKILL. Pass is judged by the stall bound.

| T0+ | Who | Kill | Expect |
|---|---|---|---|
| 15 m | gov5 | member 0, restart +10 s | no stall (gap <= 32 s) |
| 19 m | rs | member 3, restart +10 s | no stall |
| 23 m | n42-26 | member 5, restart +10 s | no stall |
| 27 m | gov5 | member 1, restart +10 s | no stall |
| 31 m | rs | member 4, restart +10 s | no stall |
| 35 m | n42-26 | member 6, restart +10 s | no stall |
| 40 m | n42-26 | whole client {5,6}, held down to T0+45 m | live at exactly quorum (5 left), no stall |
| 42 m | rs | member 3 while n42-26 is down, restart at T0+43 m | HALT (4 < 5), then resume within restart + 24 + 8 s |
| 45 m | n42-26 | restart {5,6} | - |
| 50 m | gov5 | whole client {0,1,2}, restart +10 s | HALT (4 left), then resume within measured restart + 24 + 8 s |
| 62 m | rs | headers, tx check, HEADERS_DONE | - |

AM32: add one more base timeout only when the clamp lands the view on the same dead leader (coordinator ruling).
At n = 7 the timeout grows every g = min(f+1, 3) = 3 timeouts. During the 60 s step-3 halt, read the actual
timeouts from the logs before calling the resume late. Step 3 is skipped and logged VOID if the n42-26 RPCs
20145/20146 are not both down at T0+42 m.
Pass: every kill within its bound; headers 0..H equal on all seven; txhash N/N; requestsHash empty on 1..H;
0 refusals; the AM39 extraData accepted by all three clients at load (a refusal at start makes the round VOID).

Arm (rs, once bin-main-20261129 is complete and peers-b7.txt is filled):
```
bash /data/n42-build/audit-notes/devnet/mx-arm-b7.sh mxb7 1795981800
```

## Posting text (ready to paste)

```
[rs] v1.3 closing matrix: D-catchup (mxdcu) then B7 (mxb7), back to back after mxa1dep. Round lock as usual.

== mxdcu — D-catchup, T0 1795976100 = 13:15 EST ==
Genesis: /data/blockchain/wr-logs/qs-scratch/profile1/gate6/genesis-mxdcu.json (posted with sha256 at arm time; 5 validators, epochLength 20, chain 1144, no AM39 digest, like mxd1)
Layout as mxd1: gov5 {0}, rs {1,2}, n42-26 {3,4}; p2p 30700+i, RPC 20140+i (n42-26 also 30710+i/20150+i/19700+i); CPUs 192-226,228-255 only (99/227 are faulty)
rs peers: 1 /ip4/127.0.0.1/tcp/30701/p2p/16Uiu2HAmBi6RLpP1KR3UXvHT27C124oBbSCCQTSmMTywrJGaYStA
          2 /ip4/127.0.0.1/tcp/30702/p2p/16Uiu2HAmDgfa55JN7HKhT555VPtYoFFVZNGb41TnWBN71EVAaSSo
Load: rs, 30 tx/s sharded, T0+60 s .. T0+71 m.
Rejoins (each: SIGKILL, wipe the whole datadir but KEEP keys/node key, hold down, restart so it syncs from genesis by range):
  rs 2:     kill T0+8 m (13:23), restart >= T0+20 m (13:35) once the head is >= 2 boundaries past its last height
  gov5 0:   kill T0+29 m (13:44), restart T0+41 m (13:56): check first that the fleet head is >= 2 boundaries (blocks 1+20k) past member 0's last height; at the latest T0+44 m
  n42-26 4: kill T0+50 m (14:05), restart T0+62 m (14:17), same check; at the latest T0+65 m
  AM43: if your binary has the interim operator floor, give the rejoiner the fleet's current view as its floor (gov5 --consensus.vote-floor <view>, n42-26 N42_CONSENSUS_VOTE_FLOOR=<view>); 0 at the T0 start of a fresh member.
No other kills. End: T0+73 m (14:28). rs dumps headers, runs txhash-check over all five RPCs, then touches HEADERS_DONE. Keep your RPCs up until HEADERS_DONE, then dump headers 0..H and go down.
Pass per rejoiner: reaches the head; first vote <= 32 s after reaching the head (stall bound, restart = restart -> head); zero "validator set unavailable" / "not in history" / refused-QC lines. Please report for your rejoiner: blocks pulled, pull time, boundaries crossed, restart -> head, head -> first vote.
Round: no head gap > 32 s; headers equal on all five; txhash N/N; requestsHash empty.
Pre-req n42-26: the item 16(b) fix must be in the binary you run; please post its commit.

== mxb7 — B7 (B7-gov5), T0 1795981800 = 14:50 EST ==
Genesis: /data/blockchain/wr-logs/qs-scratch/profile1/gate6/genesis-mxb7.json = bprep/genesis-b7-am39.json with timestamp = T0 (chain 1144, 7 validators, epochLength 10800; AM39 extraData = configDigest 0xba96a649384be2e07baefdcca6b1daebd51ac3bfa87bfdd92d53e4a76758810e; the timestamp is not in the digest). Your AM39 load check must accept it.
Layout (bprep/LAYOUTS.md B7-gov5, n=7 f=2 quorum 5): gov5 {0,1,2}, rs {3,4}, n42-26 {5,6}; p2p 30700+i, RPC 20140+i; gov5 extras 21140+i/6210+i, n42-26 extras 30710+i/20150+i/19700+i; CPUs 192-226,228-255.
rs peers: 3 /ip4/127.0.0.1/tcp/30703/p2p/16Uiu2HAmRE2RnW3JZyzywgVvhkVLC3wb9FYrnyNH7szsgrGDtr11
          4 /ip4/127.0.0.1/tcp/30704/p2p/16Uiu2HAm4jUkbgZLGZ81aLqybZGSSYKvaBcpFtyWeGQX17Adsxbx
PLEASE POST your peer ids for members 0, 1, 2 (gov5) and 5, 6 (n42-26) before 14:30; rs writes them to bprep/peers-b7.txt, and the rs arm refuses without them.
Fresh fleet vote floor (AM43 interim): gov5 --consensus.vote-floor 0; n42-26 N42_CONSENSUS_VOTE_FLOOR=0 (rs passes --consensus.vote-floor 0 if its binary has the flag).
rs binary: main build bin-main-20261129 (AM39). Please post the commits you run.
Kills (SIGKILL; restart +10 s unless stated):
  T0+15 m gov5 0 | T0+19 m rs 3 | T0+23 m n42-26 5 | T0+27 m gov5 1 | T0+31 m rs 4 | T0+35 m n42-26 6     (each: no stall)
  T0+40 m n42-26 kills {5,6} and holds them down until T0+45 m                                       (5 left: live, zero margin)
  T0+42 m rs kills 3, restarts T0+43 m                                                                (4 left: HALT, then resume)
  T0+50 m gov5 kills {0,1,2}, restart +10 s                                                            (HALT, then resume)
Load: rs, 30 tx/s sharded over all seven RPCs, T0+60 s .. T0+58 m. End: T0+62 m (15:52), rs headers, txhash check, then HEADERS_DONE; keep your RPCs up until HEADERS_DONE.
Pass: no-stall gaps <= slot + one base timeout (32 s); a stall resumes within measured restart + 24 + 8 s (+AM32's extra base only on the same dead leader); headers equal on all seven; txhash N/N; requestsHash empty; 0 refusals.
```

## Open points and how they were resolved here

- **Which B7 layout.** LAYOUTS.md draws four B7 layouts, and the scope freeze says "one B7 round". Chosen: B7-gov5, the plan's B1
  row (3 gov5 / 2 rs / 2 n42-26). It has one unique largest client for kill step 4, and it uses only two rs members (CPU headroom).
  Smallest client for step 2: n42-26 (tied with rs at 2). n42-26 was chosen so that step 3's extra kill is an rs member,
  which the runner times exactly and checks for (n42-26 actually down).
- **"6 kills" (plan B1) versus LAYOUTS step 1.** Read together as two per-member kills per client (gov5 0/1, rs 3/4, n42-26 5/6).
- **D-catchup's stall bound.** "Measured restart" for a rejoin from genesis is taken as restart -> reaching the head, so the
  vote must follow the head within 24 + 8 s. The catch-up time itself has no bound in the plan; it is reported, and
  anything over 300 s is flagged.
- **D-catchup and AM43.** A wiped member has no journal. Under AM43-interim it abstains unless it has an operator floor. With the
  flag, the rs rejoiner gets the fleet's current view (member 1's last `view=`), which is a safe upper bound on what key 2 signed.
  bin-mx has no such flag (pre-AM43: a missing journal is treated as fresh). The other two clients are told the same rule in the posting.
- **D-catchup binary and genesis.** bin-mx with a non-AM39 genesis, like mxd1/mxd2, because D-catchup belongs to the current matrix batch.
  To run it on AM39 mains instead, set DCU_BIN and stamp the digest into the cut first (`p1-config-digest.py`). The arm does not do that.
- **Peer ids for B7.** Only gov5 member 0 and n42-26 3/4 (5-set) are known, so the B7 arm requires a posted peer file.
- **Header dump order.** txhash-check needs every RPC, so it runs before HEADERS_DONE. The other clients go down after HEADERS_DONE.

## Round 3: mxclose, the closing mixed AM37 round on the three final mains (drafted 2026-11-29, not armed, no T0)

Scope: "v1.3 scope freeze", last line of "Matrix to close v1.3": the closing mixed AM37 round on the three final mains,
with E7a, AM42 (items 1, 3, 4, 5) and AM43-interim (an operator floor, or abstain). Files: `mx-arm-close.sh`
(checks, genesis cut, rs init, arm under the round lock) and `mx-run-close.sh` (the runner). No T0 is set yet: `<T0>`
below is a placeholder, and every time is given as T0+offset.

Layout as mxd1 (n = 5, f = 1, quorum 4). Only one member may be down at a time except in step 2.

| member | client | peer id | ports |
|---|---|---|---|
| 0 | gov5 | 16Uiu2HAmHzBkRq62mG95vsjKMuYQBezZCtjPXYWUoyVxMxi71aB3 | p2p 30700, RPC 20140, extras 21140, 6210 |
| 1 | rs | 16Uiu2HAmBi6RLpP1KR3UXvHT27C124oBbSCCQTSmMTywrJGaYStA | p2p 30701, RPC 20141, extras 31701, 20341, 20441 |
| 2 | rs | 16Uiu2HAmDgfa55JN7HKhT555VPtYoFFVZNGb41TnWBN71EVAaSSo | p2p 30702, RPC 20142, extras 31702, 20342, 20442 |
| 3 | n42-26 | 12D3KooWF6JuH3LLjYTBfXx6J5M95zDWewcAE3miBa5T5hWq5GP6 | p2p 30703, RPC 20143, extras 30713, 20153, 19703 |
| 4 | n42-26 | 12D3KooWRnqrRzGw5moykvtJqE1j8SALva6Eotm8exhaL4PNcg44 | p2p 30704, RPC 20144, extras 30714, 20154, 19704 |

If a final main changes a peer id, put `<member> <peer id>` lines in a file and arm with `CLOSE_PEERS=<file>`.
CPUs 192-226,228-255 for every client (99/227 faulty). /data needs at least 60 GB free (the arm and the runner both check).

**n42-58 rulings (2026-11-29, round approved).** (1) The delete-journal file set stays as drafted; it is checked against the code below.
(2) Every wait for a rejoiner to reach the head is capped at that rejoiner's restart + 8 min. At the cap the runner logs FAIL for that
rejoiner's catch-up and carries on; the timeline never stretches. (3) head -> first vote is measured from each rejoiner's own
"reached head" log line, and its epoch is recorded. (4) Builds: gov5 = main with the gossip-tolerance fix (merged after mxb7);
n42-26 = main with #82 and #83. T0 is set when CLOSE_BIN is ready.

**Binaries.** rs: `CLOSE_BIN=<final main build dir>`. There is no default; the arm and the runner refuse if it is unset, if
n42 / h2_validator / h2_keygen are missing, or if `h2_validator --help` has no `--consensus.vote-floor` (no feature
detection). gov5 and n42-26: the arm refuses until `bprep/gov5-close-build.txt` (gov5 main with the gossip-tolerance fix merged after mxb7) and
`bprep/n42-26-close-build.txt` (n42-26 main with #82 and #83) exist,
each with a `commit <sha>` line and a `binary <path>` line (same format as `bprep/n42-26-b7-build.txt`; the paths can be
overridden with `CLOSE_GOV5_BUILD` / `CLOSE_N26_BUILD`).

**Genesis.** `gate6/genesis-mxclose.json` = `mx-genesis.py <out> <T0>`: e9i's Amsterdam profile-1 genesis with 5 validators,
epochLength 10800, chain 1144, 8282 predeploys, and no alloc storage. extraData is set to the AM39 configDigest from
`p1-config-digest.py`. The arm changes only the extraData line, checks that with a diff, and refuses a cut that fails
`--check`. It also re-checks that the timestamp is not in the digest, by comparing the digest of a T0+1 copy.
Dry check in scratch (11-29): two cuts at different T0 gave the same digest `0x062330ca91e77245f8d629c1ceb3c7309bf2c765efe59a2a064aaf8156fca358`.
So the timestamp is not in the digest, because it covers `config` only. The unstamped cut fails `--check` (extraData `0x`), and
the stamped one passes. The B7 arm's sed (`0x[0-9a-fA-F]+`) would not match the empty `0x`; this arm uses `*`.

**Vote floor at T0:** 0 on every client. rs uses `--consensus.vote-floor 0` on every start, except in steps 3 and 4.
gov5 uses `--consensus.vote-floor 0`, and n42-26 uses `N42_CONSENSUS_VOTE_FLOOR=0`. A floor never lowers an existing journal's floor, so
restarts may keep passing 0.

**Load.** rs runs it: 30 tx/s sharded (`mx-load.sh`, 8 disjoint senders per RPC), from T0+60 s to T0+63 m.

### How the floor value is obtained and passed (steps 3 and 4)

- **Source.** The fleet view comes from the live rs members' validator logs (members other than the one restarting).
  The runner reads the last 20000 lines of each `m<i>/v.log` and takes the largest of the last `advanced to new view view=N`
  (`n42::cl::engine`, debug, on by `RUST_LOG=info,n42=debug`) and the last `COMMIT view=N` + 1.
  Floor = fleet view + 2. The runner also logs the age of the view line and warns if it is over 40 s.
  No RPC exposes the current view: `--metrics` has only `n42_committed_view`, and the round tool does not enable it.
- **Passing it on.** The runner writes `<round>/floor-m<i>.txt` atomically (tmp + rename). The file holds one line: the floor
  as a decimal integer. Next to it, `floor-m<i>.src` says where the value was read and when. Write times:
  rs 2 just before its restart, gov5 0 at **T0+37m50s** (`floor-m0.txt`), n42-26 4 at **T0+46m50s**
  (`floor-m4.txt`), and rs 1 just before its re-floor restart.
- **Safety.** The wiped key last signed at its kill, 3 minutes earlier. The fleet view 10 s before the restart is far above
  that, so a floor read slightly early is still safe. Freshness matters only for the AM42 bound: the first permitted vote is
  at floor + 1, so a floor read just before the restart leaves the first vote about 3 slots away.
- **Fallback for gov5 / n42-26.** If the file has not appeared 60 s after your restart time, take your own other live
  member's current view + 2 (n42-26: member 3), or ask. Do not start the wiped member without a floor, because it would
  abstain and fail the head -> first vote gate.

### Timeline

| T0+ | Who | Action | Expect |
|---|---|---|---|
| 0 / 10 s | all | members up (gov5 0, n42-26 3/4 at T0; rs 1/2 at T0+10 s), floor 0 | - |
| 60 s | rs | load 30 tx/s to T0+63 m | - |
| 10m00s | gov5 | **1a** AM37 per-member: SIGKILL member 0 on its first commit line after 10m00s, restart +10 s | gap <= 32 s |
| 13m00s | rs | **1b** the same for member 1 (`am37-fastkill.py` on `m1/v.log`, `^COMMIT view=`; kills only m1) | gap <= 32 s |
| 16m00s | n42-26 | **1c** the same for member 3 | gap <= 32 s |
| 19m50s | all | **2** arm killers on `am35-trigger/mxclose-wsk` (timeout >= 120 s) | - |
| 20m00s | rs | **2** watcher on rs `^COMMIT view=` lines; writes the trigger on the first one (by time at 20m30s if none) | - |
| on trigger | all | **2** SIGKILL every validator and EL of your client | HALT |
| **21m00s** | all | **2** restart all your members at exactly T0+1260 s | resume <= last RPC up + 32 s |
| 26m00s | rs | **3a** member 2: SIGKILL, delete `m2/el` + `m2/consensus` (keys kept), `n42 init` from genesis, down 180 s, restart with `--consensus.vote-floor <view+2>` | head -> vote <= 32 s |
| 35m00s | gov5 | **3b** member 0: SIGKILL, delete the whole datadir but keep the keys/node key | - |
| 37m50s | rs | writes `floor-m0.txt` | - |
| **38m00s** | gov5 | **3b** restart 0 from genesis with `--consensus.vote-floor $(cat <round>/floor-m0.txt)` | head -> vote <= 32 s |
| 44m00s | n42-26 | **3c** member 4: the same wipe | - |
| 46m50s | rs | writes `floor-m4.txt` | - |
| **47m00s** | n42-26 | **3c** restart 4 from genesis with `N42_CONSENSUS_VOTE_FLOOR=$(cat <round>/floor-m4.txt)` | head -> vote <= 32 s |
| 53m00s | rs | **4** member 1: SIGKILL; delete `consensus/vote-log.bin`, `consensus-checkpoint.json`, `vote-floor.bin` (EL datadir, `block-journal/`, keys kept) | - |
| 53m10s | rs | **4** restart 1 WITHOUT `--consensus.vote-floor` | abstains, Timeouts only; chain on 4 of 5 |
| 58m10s | rs | **4** (re-floor, `CLOSE_REFLOOR=1` default) SIGKILL 1; restart ~58m20s with floor = fleet view (from rs 2) + 2 | votes again |
| 63m00s | rs | load ends | - |
| 65m00s | rs | rs headers 0..H, block hash compare on all five RPCs, `txhash-check.py`, then **HEADERS_DONE** | - |
| after HEADERS_DONE | gov5, n42-26 | dump headers 0..H, go down | - |

No step waits: every event runs at its scheduled time, and the runner only logs a warning if the five RPCs are not within one
block of each other at that moment (ruling 2). Each rejoiner is measured in the background, capped at its restart + 8 min.
If it is not at the head by then, the runner logs `catch-up FAIL` for it and carries on. A rejoiner that is still pulling when
the next event starts leaves two members out, so the round loses quorum; that is a FAIL, and the event is not postponed.
Runner length: about T0+65 m, plus the tx check (at most 15 m), plus 3 m teardown, so about T0+85 m at most.

### Pass criteria

1. **AM37 per-member (1a-1c):** each kill came on the member's own commit line, and the member restarted 10 s later and votes again.
   No fleet-head gap is over 32 s (34 s with 2 s sampling).
2. **AM37 whole set (2):** the kill came on the trigger (the commit-timed one, not the time fallback). All five RPCs are up again,
   and the first new block above the restored heads comes within measured restart (kill -> last RPC up) + 24 + 8 s.
   AM32 allows one more base timeout (+24 s) only when the clamp lands the view on the same dead leader. Read the logs before
   calling a resume late. Heads equal afterwards.
3. **Wipe-and-rejoin (3a-3c), each client:** reaches the fleet head without operator action within restart + 8 min (else
   catch-up FAIL), and **head -> first vote <= 32 s (AM42 bound, GATE)**. This is measured from the rejoiner's own "reached
   head" log line (epoch) to its first vote (epoch). For rs, the reached-head line is the first `n42.h2.node: catch-up
   finished ... complete=true` line after the restart whose `height=` is at or above the fleet head. The fleet head is the
   max over the other four RPCs in the last `heights.tsv` sample at or before the line's time. If no such line exists, the
   first `sync mode: live` line is used and named as the fallback in the log. The first vote is the first
   `sending vote to leader`. The runner logs both epochs. Checked on mxd1's kept logs: m1's line is
   `catch-up finished from=195 height=196 target=196 complete=true` at 1795959795.995, against fleet head 196. Report blocks pulled, pull time and restart -> head. The rs runner logs these for member 2
   (`catchup 2` plus the heights report) and, from RPC, the first answer and head times for gov5 0 and n42-26 4.
   gov5 and n42-26 report their own head -> first vote, and the floor line their node logged.
4. **Delete-journal, no floor (4), rs 1:**
   - `journal missing, no floor source, abstaining` at start.
   - 0 lines of `sending vote to leader` / `commit vote released after durable lock` / `sending commit vote` after the restart.
   - 0 `built a block to propose`.
   - At least 1 own `view timed out` (Timeouts only).
   - The fleet head advances at least 10 blocks in the 300 s window, on 4 of 5 at quorum 4, with no gap over 34 s.
   - Re-floor: logs `vote floor   : <F>` and casts a vote within 120 s.
5. **End:**
   - Block hashes 0..H equal on all five RPCs, and the header dumps of all five equal.
   - `txhash: N/N on all members` (rc 0).
   - requestsHash = sha256("") on 1..H.
   - 0 refusals on every client (rs counts every v.log*/el.log* of the round).
   - No fleet-head gap over 34 s except the step-2 window. The runner prints a gap verdict that excludes only the gap
     spanning the whole-set kill.
   - `mx-heights-report.py` output in the log.
6. **Cleanup:** the rs `el/` and `consensus/` datadirs are deleted after teardown. Logs, TSVs, headers and floor files are kept.

### Delete-journal check against the code (ruling 1)

Branch `feat/am43-journal-floor`, `crates/n42/h2-node/src/persistence.rs`. `ConsensusStore::open` decides "found" from exactly
three files in the consensus dir: `vote-log.bin`, `consensus-checkpoint.json` and `vote-floor.bin` (`JournalFiles`). The
partial-journal refusals in `load` (rule 5) fire only on a checkpoint without the log, or a floor file without the log, or a
checkpoint recording votes over an empty log. With all three files deleted, nothing is found, so neither refusal fires.
`h2_validator` calls `store.vote_log()` before `load`, and that creates an empty log. `load` then reads an EMPTY record and
no checkpoint, and returns `None`. `floor_start(None, None)` reads the floor file as `Absent` and returns `Abstain`, writing
"no floor". The node prints `vote floor   : journal missing, no floor source, abstaining ...`. So the node sees an absent
store, not a partial one.
`block-journal/` (`block_journal.rs`, `JOURNAL_DIR`) is a separate store that `ConsensusStore` never reads, so keeping it
does not change that outcome. Deleting `vote-floor.bin` too is required: left alone, it is "a vote floor without its vote log"
and the start is refused.

### Per-client instructions

- **rs (this host):** once both posts are in, arm with `CLOSE_BIN=<final main> bash mx-arm-close.sh mxclose <T0>`
  (`NOARM=1` first to check). The runner does steps 1b, 2 (rs side), 3a, 4 and the end.
- **gov5:**
  - Member 0 starts at T0 with `--consensus.vote-floor 0`.
  - 1a: the trigger is your commit line (`"msg":"hotstuff: block committed"` in `<datadir>/log/n42.log`); restart +10 s.
  - 2: the killer is on `am35-trigger/mxclose-wsk`; restart at T0+21m00s.
  - 3b: kill at T0+35m00s, wipe, restart T0+38m00s with the floor from `floor-m0.txt`.
  - Report your 3b numbers. Keep your RPC up until HEADERS_DONE.
- **n42-26:**
  - Members 3 and 4 start at T0 with `N42_CONSENSUS_VOTE_FLOOR=0`.
  - 1c: member 3, trigger `N42_COMMIT_STATE: Committed view=` in its `node.log`; restart +10 s.
  - 2: the killer is on `am35-trigger/mxclose-wsk`; restart both at T0+21m00s.
  - 3c: member 4, kill T0+44m00s, wipe, restart T0+47m00s with the floor from `floor-m4.txt`.
  - Report your 3c numbers. Keep your RPCs up until HEADERS_DONE.

### Posting text (ready to paste; fill <T0> and the EST time when armed)

```
[rs] v1.3 closing round mxclose — mixed AM37 on the three FINAL mains (E7a, AM42, AM43-interim). Round lock as usual. T0 = <T0> (<hh:mm> EST), not set yet.
PRE-REQ (the rs arm refuses without these): please post your final main as bprep files in /data/n42-build/audit-notes/devnet/bprep/:
  gov5-close-build.txt (gov5 main with the gossip-tolerance fix, merged after mxb7) and n42-26-close-build.txt (n42-26 main with #82 and #83),
  two lines each: "commit <sha>" and "binary <path>". rs runs CLOSE_BIN=<final rs main>; T0 is set when it is ready.
Genesis: /data/blockchain/wr-logs/qs-scratch/profile1/gate6/genesis-mxclose.json (posted with sha256 at arm time): chain 1144, 5 validators, epochLength 10800, 8282 predeploys,
  AM39 extraData = configDigest (0x062330ca…a358 if the config is unchanged; the timestamp is not in the digest). Your AM39 start-up check must accept it.
Layout as mxd1: gov5 {0}, rs {1,2}, n42-26 {3,4}; n=5 f=1 quorum 4; p2p 30700+i, RPC 20140+i (gov5 extras 21140+i/6210+i, n42-26 30710+i/20150+i/19700+i); CPUs 192-226,228-255 only.
rs peers: 1 /ip4/127.0.0.1/tcp/30701/p2p/16Uiu2HAmBi6RLpP1KR3UXvHT27C124oBbSCCQTSmMTywrJGaYStA
          2 /ip4/127.0.0.1/tcp/30702/p2p/16Uiu2HAmDgfa55JN7HKhT555VPtYoFFVZNGb41TnWBN71EVAaSSo
Vote floor at T0: 0 everywhere (gov5 --consensus.vote-floor 0; n42-26 N42_CONSENSUS_VOTE_FLOOR=0; rs --consensus.vote-floor 0).
Load: rs, 30 tx/s sharded over all five RPCs, T0+60 s .. T0+63 m.
Events (every kill a SIGKILL of validator + execution layer):
 1 AM37 per-member, commit-timed (kill on the member's FIRST own commit line after the window opens), restart +10 s:
     T0+10m00s gov5 0 (trigger '"msg":"hotstuff: block committed"')   T0+13m00s rs 1   T0+16m00s n42-26 3 (trigger 'N42_COMMIT_STATE: Committed view=')
 2 AM37 whole set: arm your killer by T0+19m50s on /data/n42-build/audit-notes/devnet/am35-trigger/mxclose-wsk (am35-trigger-watch.sh contract; timeout >= 120 s).
     rs writes it on the first rs "COMMIT view=" line after T0+20m00s (by time at T0+20m30s at the latest). SIGKILL ALL your members on it.
     RESTART ALL your members at exactly T0+21m00s (epoch <T0+1260>). Bound: first new block <= last RPC up + 24 + 8 s.
 3 wipe-and-rejoin, one per client (SIGKILL, delete the whole datadir but KEEP keys / node key, start from genesis so it pulls by range),
   with the operator floor = fleet view + 2 read from /data/n42-build/audit-notes/devnet/mxclose/floor-m<i>.txt (one line, the integer; .src says how it was read):
     rs 2:     kill T0+26m00s, restart +3 m (rs)
     gov5 0:   kill T0+35m00s, restart T0+38m00s with --consensus.vote-floor $(cat .../mxclose/floor-m0.txt)  (file written at T0+37m50s)
     n42-26 4: kill T0+44m00s, restart T0+47m00s with N42_CONSENSUS_VOTE_FLOOR=$(cat .../mxclose/floor-m4.txt)  (file written at T0+46m50s)
     If the file is missing 60 s after your restart time: use your other live member's current view + 2. Never start a wiped member without a floor.
     GATE: head -> first vote <= 32 s (AM42), measured from your rejoiner's own "reached head" log line. Please report: the exact text of that line and its
     epoch (unix s with ms), your first-vote line and its epoch, restart -> head, blocks pulled, pull time, and your floor log line. Catch-up cap: restart + 8 min
     (FAIL after that; the timeline does not move). rs uses its first "catch-up finished ... complete=true" line at height >= the fleet head.
 4 AM43 delete-journal, rs 1 only (nothing for you to do; all four of you must be up): T0+53m00s kill, delete vote log + checkpoint (+ floor file), restart T0+53m10s WITHOUT a floor:
     it must log "journal missing, no floor source, abstaining" and send Timeouts only while the chain runs on 4 of 5; at ~T0+58m20s rs restarts it with a floor and it votes again.
     Expect a 32 s gap at each of member 1's leader views in that window.
End: T0+65m00s rs dumps headers, compares block hashes on all five RPCs, runs txhash-check, then touches HEADERS_DONE. Keep your RPCs up until HEADERS_DONE, then dump headers 0..H and go down.
Pass: no gap > 32 s outside step 2; step 2 resumes within measured restart + 24 + 8 s; every rejoiner head -> first vote <= 32 s; step 4 as above;
headers equal on all five; txhash N/N; requestsHash empty; 0 refusals on every client.
```

### Open points

- **The rs final main is not there yet.** `--consensus.vote-floor` is on `feat/am43-journal-floor` (8b8629f40) and not on main
  (a6320dd84). The arm refuses until `CLOSE_BIN` has a build with it, and that build should also carry the E7a/AM42 fixes.
  The two client build files do not exist yet (gov5: main with the gossip-tolerance fix; n42-26: main with #82 and #83).
  T0 is set when CLOSE_BIN is ready.
- **Which files the delete-journal case deletes.** Settled by ruling 1 and checked against the code (section above).
- **Abstainer timeouts.** "Timeouts only" is checked as: at least one own `view timed out` and zero vote or proposal lines. An
  abstaining member that is not the leader advances on the others' QCs and may time out only at its own leader views,
  about one in five.
- **Restart timing in step 2.** The restart is at an absolute time, not at trigger + N, so all three clients restart together.
  The kill time therefore varies by up to one slot (8 s), or 30 s on the time fallback.
- **Header dumps.** The runner compares block hashes over RPC itself. The cross-client header-dump compare is still the coordinator's.

## mxclose2 re-arm and gate definitions (2026-11-29, rulings by n42-58)

**Re-arm.** mxclose (T0 16:30) is VOID: n42-26 members 3 and 4 never came up, and the chain stayed at genesis with 3 of 5.
Its runner ran to the end on its own (every step FAIL with "no RPC"). Its datadirs are deleted and its logs kept.
- Re-armed as **mxclose2**, T0 1796005800 (21:30 EST).
- Genesis `/data/blockchain/wr-logs/qs-scratch/profile1/gate6/genesis-mxclose2.json`:
  - sha256 999b39a21ebf7f17c62de2aac223a525033071b0071f5644cd5730f20b4cb391;
  - configDigest = extraData 0x062330ca…a358;
  - genesis hash 0xe4624afab2d48181be03e5b6e892033b097e055be547e27975ddd10da348c0b9.
- Builds:
  - rs b72919532 (bin-close-v13);
  - gov5 3b28a1ef;
  - n42-26: main with #84 + #85 if final in its build file by 21:10, otherwise 122623721.
- Every client confirms "armed" by 21:15. Otherwise the round is void before it starts; there is no partial run.

**Rejoin gate (head → first vote ≤ 32 s), per rejoiner, measured from its own logs:**
- The clock starts at the LAST "reached head" line before the member's first vote after its restart.
- If the member was started with a floor F, the clock starts at the LATER of that line and the moment the fleet enters
  the first view ≥ F. Before that, the member may not vote by rule.
- The reached-head lines:
  - rs: the last `catch-up finished ... complete=true` at a height ≥ the fleet head (fallback: `sync mode: live`);
  - gov5: `sync: caught up, notifying consensus (AM42)`;
  - n42-26: as posted in its build file.
- The rs runner logs the FIRST reached-head line. Under this ruling the verdict is recomputed after the round from
  the logs; the runner is not edited while armed.

**Stall bounds (amended from mxb7):**
- k consecutive dead-leader views: a fleet head gap up to k·base + slot, plus 2 s of sampling. With base 24 s and slot
  8 s, two dead leaders in a row (the quorum-exact step) give 56 s. The plan's earlier "no stall at exactly quorum" was
  wrong: AM33 g=3 means no doubling within that run, which is correct client behaviour.
- Quorum restored by a restarted member: up to restart + one re-broadcast period + base + slot = 24 + 24 + 8 = 56 s.
  mxb7 observed 52 s.
- Whole-set kill: the first new block within measured restart + 24 + 8 s (plus AM32's extra base only on the same dead
  leader), as before.
