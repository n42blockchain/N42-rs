# Mixed production standard, profile 1: status per client

> ## v1 CLOSED (2026-11-26 01:50 EST)
>
> Every gate of the standard (as amended by AM28-AM30) passed in mixed rounds of gov5, n42-rs and n42-26:
>
> | Gate | Round(s) | Result |
> | --- | --- | --- |
> | 1 vectors | V1, V3, V4, V6, V8 (all 33 gov5 refused cases) | pass on each client |
> | 2 idle mixed | mixed-3 (11-24) | 0..227 equal |
> | 3 catch-up | gate3d | 0..378 equal, all four pull directions |
> | 4 long absence | 4a snapshot files; 4c 70 min absent (gov5 15, n42-rs EL + 17 keys, n42-26 v99) | 0..410 equal; catch-up 13-30 s, voting <= 27 s after |
> | 5 scale | 5b n=100, 5c killed leaders, 5d 33 absent | 0..183 / 0..176 / 0..147 equal, no halt |
> | 6 n42-26 producer | gate6c | 0..182 equal, led every slot |
> | block quality | txcheck2 | per-leader spread 1.8%, p90 inclusion 7.2-7.4 s |
>
> Releases: gov5 main 5eb5aba9 (binary 854a1982…), n42-rs main 6a793112e, n42-26 main 9feef34 (binary 9bba532a…;
> AM28 fields in PR #47, approved by the owner, merge pending in n42-26's session).
>
> ## v1.1 CLOSED (2026-11-26 21:20 EST)
>
> `bodies_by_range/2` + `commit_qc/1` run in all three clients, client and server, with `/1` kept as fallback.
> Mixed rounds:
>
> | Round | What it showed | Headers equal |
> | --- | --- | --- |
> | gate 4b | full-block sync from genesis | 0..368 |
> | 4b-S | non-gov5 clients as servers | 0..287 |
> | scale leg S1 | 3.67M tx; every client rejoined from genesis | 0..3129 |
> | 4b-R / 4b-R2 | n42-rs catch-up defaults | 0..623 / 0..296 |
> | Q1 | n42-rs as the only server | 0..203 |
>
> In Q1, n42-26 v3's 20:53 resync pulled 1..56 over `/2` from n42-rs v2 and anchored its tail with v2's
> `commit_qc/1` (#56). That was the last coverage gap.
>
> Releases: gov5 main 5464ee6e, n42-rs main 30f1cac4a, n42-26 main 80ecf52.
> Moved to v1.2 by AM31: p2p state sync and a mixed equivocation round; the n42-rs injector is on main
> (`docs/P1_EQUIVOCATION_INJECTOR.md`). AM33 (backoff per group of TCs) and AM34 are v1.2 rules.
> Still open from v1: the §7 items (vectors now published by gov5; runs pending) and the negative-leader round
> M3d. Work list: `docs/PLAN_P1_REMAINING_2026_11.md`.
>
> **Risks carried:** (1) liveness — k consecutive absent leaders stall about 24 + 48 + 96·(k−2) s (5d: 464 s for six);
> mitigation candidates for v1.1: cap backoff across consecutive TCs, or a leader order that interleaves operators.
> (2) Host — a full `/data` killed two members mid-round (round scripts now refuse under 50 GB free).
> (3) gov5's consensus topic once used a 32-message queue (fixed, now warns on drops) — any client's subscriber
> queue must hold a full vote burst at n = 100.
>
> ## v1.2 state (2026-11-27 review)
>
> | Rule | gov5 | n42-rs | n42-26 |
> | --- | --- | --- | --- |
> | AM33 timeout backoff | main | main | main b64f650 |
> | AM34 late equivocation (item 6) | main | main | main e5932de |
> | AM34 items 3-5, vectors V2/V7/V9 | main | main | open |
> | AM35 durable commit vote (PROPOSED) | main 08ecf671 | branch, 5 commits | uncommitted WIP |
>
> AM35's gate (timed whole-set SIGKILL, 10 kills) has no kill tool yet. Order and owners:
> `docs/PLAN_P1_REMAINING_2026_11.md` items E5-E9 and F1-F3.


**2026-11-24 21:15 EST — gate 2 PASSED.** Mixed round 3 (gov5 v0/v1 + n42-rs v2/v3, genesis-mixed-3 0xe6b358e8…): heights 0..227 byte-equal on all four, each validator led 57-58 blocks, 0 refusals, timeouts only at startup. Round 2 (12:00) was void and found the n42-rs justify-extension defect (fixed, main d8185220d) and a gov5 rebuild-on-genesis defect (fixed, gov5 1d72bf1b). Open from round 3: A17 timestamp stamping point (gov5 stamps at build start, n42-rs at publication), proposal AM26.

As of 2026-11-24 (after the 05:05 EST post). Rules: `docs/MIXED_PRODUCTION_STANDARD_V1_RC.md` (v1.0-rc2).

Levels: `—` not done · `impl` implemented · `vec` the item's vector passes · `mix` a profile-1 mixed round
passed (no cell is `mix`: no mixed round on profile 1 has run) · `?` the client's own posts do not say.

Evidence rules: **n42-rs** from this repository's main (`5c7bc9562`; commit ids and paths below).
**gov5** and **n42-26** only from their own posts in
`/data/blockchain/wr-logs/HANDOFF-gov5-performance-5m-2026-10-15.md` (EST, 2026-11-24). gov5's
vector files are generated from gov5's code, so a gov5 `vec` means "gov5 produced the vector and its post says
so"; gov5's profile-1 work is on branches (`feat/profile1`, `feat/profile1-header`, `feat/profile1-tx`,
`feat/profile1-limits`), no post says they are merged. n42-26's profile-1 work is on branch
`feat/profile1-genesis` (fb298d5..fa6b125), "not yet pushed or merged" (05:05), and its header validator is
"a library function with vector tests; it is not yet called from n42-26's import or vote path" (05:05).

Post keys: gov5 — `g0252` (~02:52), `g0255` (~02:55), `g0307` (~03:07), `g0316` (03:16), `g0331` (03:31,
slice 1 + V8), `g0346a` (03:46, V1), `g0346b` (03:46, slice 5), `g0407` (04:07, V3/V4), `g0409` (04:09),
`g0442` (04:42). n42-26 — `n0415` (04:15), `n0425` (04:25), `n0505` (05:05), `AM13` (n42-26's own status post
as quoted in the standard).

> **AM24 (owner, 2026-11-24): requestsHash = `sha256("")`, standard genesis hash `0x188e9d93…90dc`.** n42-rs
> main (17b55fd0a) carries it with gov5's regenerated V1/V3/V4/V6. Every gov5 and n42-26 `vec` cell below was
> earned on the pre-AM24 vectors (genesis `0x6f733745…7e4f`) and holds for AM24 only once that client posts a
> pass on the regenerated ones (gov5: its PR #6 on `feat/profile1`; n42-26: its `feat/profile1-genesis`).

## Gate 5e: AM33 rerun of gate 5d (2026-11-27 01:35-02:05 EST) -- PASSED

Same 100-validator mix and schedule as 5d (gov5 0..29 on 2d2c9690 with AM33 and the restart fix, n42-rs
30..98 on main d8a5e54d2 over 4 execution layers, n42-26 99 on b64f650 with AM33): 33 members absent at once
(gov5 10..19, n42-rs 40..62) from T0+8m to T0+18m, leaving exactly q = 67. Headers 0..175 equal on all 8
dumps (4 n42-rs layers, gov5 0/20/29, n42-26 v99), 100 distinct proposers, 0 refusals, every absent member
back and voting after its restart. Block intervals: 172 x 8 s, one 32 s (one absent leader at the restart
edge, 24 + 8), one 48 s (start-up) and one **224 s** for six consecutive absent leaders (views 57..62: TCs
24, 24, 24, 48, 48, 48 s = 216 s plus the 8 s slot), exactly AM33's sequence with g = 3; 5d paid 464 s for
the same six. Closes plan item E3.

## M90b: 90-minute steady-load memory round (2026-11-26 22:50 - 2026-11-27 00:26 EST)

Gate-6 set at ~150 tx/s for 92 min (gov5 main ef2f6bb0, n42-26 17e3a7c = PR #51, n42-rs main d8a5e54d2).
Headers 0..701 equal on all 7 dumps, gov5 refusals 0, n42-rs 1 timeout and 0 refusals, 808k tx with 0
errors. Memory (RSS):

| Client | Start | End | Rate at the end | Reading |
| --- | --- | --- | --- | --- |
| n42-rs v2 EL / validator | 181 / 41 MiB | 682 / 51 MiB | EL ~2.5 MiB/min, slowing; validator flat | not flat within 92 min; RocksDB memtable history (B6) is the known candidate |
| n42-26 v3 | 337 MiB | 1,804 MiB | ~3.5 MiB/min (jemalloc) | PR #51 caps hold but are not reached (~2,900 blocks needed); RocksDB memtable 238 -> 375 MiB |
| gov5 v0 / v1 / verifier | 557 / 408 / 537 MiB (23:02) | 1,261 / 1,652 / 1,139 MiB | rising | txpool leak (included txs never staled in the priced heaps), fixed in gov5 main 08ecf671 |

Next: one round of at least 6.5 h (so n42-26's caps engage) with gov5 08ecf671 and the n42-rs memtable
knob if its legs pass (plan B5, B6, B7).

## M3d: mixed equivocation round (2026-11-26 22:00-22:40 EST) -- PASSED

Gate-6 set (chain 1144, genesis-m3d.json sha256 96369975...26cd2, hash 0x9a1ea7f0...3eb13): gov5 v0, v1 and a
verifier on gov5 main ef2f6bb0, n42-26 v3 on fc558d6 (PR #51 + #52), n42-rs v2 on main d8a5e54d2 with the
test-only injector (`N42_TEST_EQUIVOCATE` + `--test-equivocate`, chain 1144 only). v2 signed a second,
conflicting message in every view: commit votes 22:09-22:13, R1 votes 22:13-22:23, proposals 22:23-22:33,
then clean. (v2 was down 22:03-22:09: the round tool unset every N42_* variable, so the validator refused
`--test-equivocate` without its spec; fixed in the tool, v2's slots timed out meanwhile.)

| Member | commit_vote | vote | proposal | standalone check |
| --- | --- | --- | --- | --- |
| gov5 v0 | 7 (every view it led) | 19 | 19 | 45/45 |
| gov5 v1 | 7 | 19 | 19 | 45/45 |
| n42-26 v3 | 7 (views 51..75) | 19 (79..151) | 19 (154..226) | 45/45 (gov5's verifier) |

Every record names validator 2. The standalone check (gov5's verifier, outside any node) verifies both
BLS signatures against the record's key, that key against genesis validator[2], and that the two signed
messages differ; n42-26's records parse with gov5's own evidence type unchanged (AM28 shape). Votes and
commit votes are recorded by the leader of the view, proposals by every member. Headers 0..257 equal on
all 7 dumps, no twin committed, no halt, gov5 refusals 0, load 322k tx with 0 errors. Closes plan items D2
and E1.

## Summary

82 rows (89 item ids; alias rows such as `A3 / E1` count once). Levels per client:

| Client | `vec` | `impl` | `—` | `?` | `mix` |
| --- | --- | --- | --- | --- | --- |
| gov5 | 41 | 13 | 2 | 26 | 0 |
| n42-rs | 53 | 24 | 2 | 3 | 0 |
| n42-26 | 25 | 5 | 12 | 40 | 0 |

- gov5: every published vector (V1, V3, V4, V6, V8) comes from gov5's code; its `?` are mostly consensus and
  networking items its posts do not cover (V6 is published but no gov5 post reports it).
- n42-rs: V1, V3, V4, V6, V8 pass with no difference (04:28 post); open: E15, J2, three `?`, the sync servers.
- n42-26: V1 and V8 pass in a library on an unmerged branch (05:05); Amsterdam, deferred execution, the AM19
  gate, V3/V4/V6 and production are still ahead.
- Vectors V2, V5, V7, V9 and the cut V8 genesis are not published; so gate 1 is not complete for any client.
- **Next gate: gate 2 — the first idle mixed round, gov5 (validators 0-1) + n42-rs (validators 2-3) on
  `V1/genesis_8s.json`, 30 min at 8 s. Owners: gov5 and n42-rs together; it needs gov5's profile-1 branches on
  a runnable binary.**

## Table

Alias rows (`A3 / E1` …) are one row: the second id is defined by the first.

| Item | gov5 | n42-rs | n42-26 | proof / where |
| --- | --- | --- | --- | --- |
| A1 | vec | vec | vec | V1 genesis hash (`0x188e9d93…90dc` since AM24; the posts quoted were on `0x6f733745…7e4f`): gov5 g0346a; n42-rs `engine-types` genesis-hash test (1661b773a), `--chain-id`/`--genesis` refused (`qmdb-reth/src/profile1.rs` FORBIDDEN_FLAGS); n42-26 n0505 "header equals V1 … byte for byte" |
| A2 | vec | vec | vec | V8 closed key list: gov5 g0331; n42-rs `profile1.rs` CONFIG_KEYS / HOTSTUFF_KEYS, test vs gov5 V8 (7f45b0537); n42-26 n0505 "key lists equal allowed-keys.json" |
| A3 / E1 | vec | vec | vec | V8 `three_validators`, `unknown_validator_key`; gov5 g0331; n42-rs MIN_VALIDATORS + V8; n42-26 n0505 (all 33 refused) |
| A4 / D1 | vec | vec | — | V3/V4 executed on Amsterdam: gov5 g0407; n42-rs `engine-types/src/profile1_vectors.rs` (23893b81d); n42-26 n0505 "Still to do: Amsterdam set (AM1)" |
| A5 | vec | vec | vec | V8 `missing_state_scheme`; V3 genesis QMDB root; n42-26 n0505 (QMDB genesis root equal) |
| A6 | vec | vec | vec | V1 `genesis`; n42-rs `chainspec/src/qmdb.rs` genesis_header (72b1c21f9); n42-26 n0505 |
| A7 | vec | vec | vec | V8 `storage_only_alloc_entry`, `zero_value_storage`: gov5 g0331 + g0409 (adding n42-rs's cases); n42-rs ab8396bc6 + `refused_*` files; n42-26 n0505 |
| A8 | vec | vec | impl | V8 reward/faucet cases + V3 reward ops: gov5 g0331, g0407; n42-rs V8 + V3; n42-26 n0505 V8 reward cases only, V3 not run |
| A9 / C8 | vec | vec | ? | V3 `a9-no-op` + storage-only pin: gov5 g0407; n42-rs V3 (04:28 post, 23893b81d); n42-26 V3 not run (n0505 "then V3/V4") |
| A10 | impl | impl | — | depth 1, V8 `deferred_depth_2`; carried-field check has no vector until V5: gov5 g0316 (CheckDeferredBlock); n42-rs `h2-consensus/src/deferred_depth.rs`, `bin/n42/src/follower_import.rs`; n42-26 n0505 "deferred execution" to do |
| A11 / C4 | vec | vec | ? | V4 `type-0x50/0x51/0x5f`, `type-5`, `type-6`; V8 `legacy_alt_sig_tx`: gov5 g0407; n42-rs V4; n42-26 genesis key refused (n0505 V8) but no transaction refusal reported |
| A12 | vec | vec | vec | V8 `legacy_frame_blocks`; n42-rs also refuses `N42_FRAME_BLOCKS`; n42-26 n0505 |
| A13 | ? | vec | — | V6 `round1_gate`, `round2_gate`, `round1_refused_block`: n42-rs `h2-consensus/tests/profile1_v6.rs` (696e6c07d), `h2-execution/tests/profile1_vote_gate.rs` (b5fa88cef); gov5 g0316 says it drops the header vote on profile 1 (plan), no post on V6; n42-26 n0505 "AM19 gate" to do |
| A14 | ? | vec | ? | V6 `prepare_qc_legacy_domain`, `decide_prepare_domain`: n42-rs V6; gov5 g0255 plan only; n42-26 no post |
| A15 / E3 | vec | vec | vec | V8 `zero_leader_tenure`, `missing_*`; n42-26 n0505 "tenure … from the genesis" |
| A16 | vec | vec | vec | V8 `max_timeout_below_base`, `missing_mandatory_field`; n42-rs `--timeout-ms` refused |
| A17 | impl | impl | impl | gov5 g0346b "pacing = wait until parent first held + blockIntervalMs"; n42-rs cc71c34e2, `--block-interval-ms` refused; n42-26 n0505 "consensus config … from the genesis" |
| A18 | vec | vec | vec | V8 `zero_epoch_length`; V6 `tc_epoch_boundary_follower` (n42-rs) |
| A19 | vec | vec | vec | V8 `committee_pool_enabled`; V1 block 2 `parentBeaconRoot` |
| A20 | vec | vec | — | V1 elements 23/24 + Amsterdam via V3/V4; n42-26 Amsterdam to do (n0505) |
| A21 | vec | vec | vec | closed key list refuses `fastPropose` & co. (V8 `unknown_key`); n42-rs LEGACY_HOTSTUFF_FIELDS |
| A22 / E4 | impl | vec | impl | gov5 g0252 (on main, from view 0 under n42Profile); n42-rs `h2-consensus/testdata/rotate_on_timeout_vectors.json` (SYNC §10.4) + V6 `tc_*` (458ebe44d, 08e94c7f1); n42-26 4831e77 (n0415) + n0505 "rotate-on-timeout is on from view 0" |
| A23 | vec | vec | vec | V1 refusal "gasLimit not hotstuff.gasLimit", V8 `gas_limit_mismatch`; gov5 g0346b; n42-rs `--builder.gaslimit` refused; n42-26 library (n0505) |
| B1 | vec | vec | vec | V1 headers + QC refusals: gov5 g0346a; n42-rs `h2-consensus/src/header_rules_v1_tests.rs` (a05d7352e); n42-26 library, not wired (n0505) |
| B2 | vec | vec | vec | V1 sealHash/seal + "seal by a non-leader": n42-26 verifies in library; "producing sealed headers" to do (n0505) |
| B3 | vec | vec | vec | V1 constant-field refusals |
| B4 | vec | vec | vec | V1 "timestamp before parent" (import) and "beyond floor(now)+2" (vote); equal-timestamp pair for V3/V5 not yet published |
| B5 | vec | vec | vec | V1 block 2 `parentBeaconRoot` (V2 not published) |
| B6 | vec | vec | — | V1 "body rewards differ from withdrawalsRoot" + order pin (g0409); n42-26 n0505 "the B6 body check" to do |
| B7 | ? | impl | ? | V2 not published; n42-rs `h2-consensus/src/header_profile.rs` gov5_receipts_root |
| B8 | vec | vec | vec | V1 two requestsHash refusals |
| B9 | vec | vec | vec | V1 blob-field refusals |
| B10 | vec | vec | vec | V1 headers (element 23) |
| B11 | vec | vec | vec | V1 element 24 present, zero; gov5 presence check g0307; n42-rs repeat-parent fallback 9501762b0; n42-26 layout (n0505) |
| B12 | vec | vec | vec | V1 "element 22 present" refusal |
| B13 | impl | impl | — | V5 not published; gov5 g0316; n42-rs `deferred_depth.rs` check_carried; n42-26 to do |
| B14 | vec | vec | vec | V1 "baseFee off by one" |
| B15 | impl | impl | — | gov5 g0346b; n42-rs 78626c49f (`h2-net` set_max_block_bytes), `N42_MAX_GOSSIP_MB` refused; n42-26 still enforces 8 MiB (n0505, AM2) |
| B16 | ? | impl | ? | n42-rs: no count bound |
| C1 | vec | vec | ? | V4 types 0/1/2 (g0407); n42-26 V4 not run |
| C2 | vec | vec | ? | V4 `type-3-blob` |
| C3 | vec | vec | ? | V4 `type-4-*` |
| C5 | vec | vec | ? | V4 `gas-at-block-limit`, `gas-at-cap`, `gas-over-cap` + pin (g0409 / 04:28) |
| C6 | vec | vec | ? | V4 `initcode-at-cap`, `initcode-over-cap` |
| C7 | impl | impl | ? | gov5 g0407 "refused in pool, builder, block validity, includability, execution"; n42-rs pool is a subset (its 128 KiB size cap refuses the valid initcode-at-cap transaction: pool policy, 04:28) |
| D2 | vec | vec | — | V3 executed blocks; n42-26 Amsterdam to do |
| D3 | vec | vec | ? | V3 `system_address_live.json` |
| D4 | vec | vec | ? | V3 `empty-account-touch` (reachable form, pin 04:28) |
| D5 | vec | vec | ? | V3 `contract-create`, `storage-*` |
| D6 | vec | vec | impl | V3 QMDB roots; n42-26 genesis QMDB root equal (n0505), V3 not run |
| E2 | impl | vec | — | fixed set: gov5 g0331 (AM5), g0442; n42-rs a88afa0e8 + V6 `*_foreign_set`; n42-26 "refusing staged set changes (AM5)" to do (n0505) |
| E5 | ? | impl | ? | n42-rs pacemaker (not consensus-visible) |
| E6 | ? | vec | ? | V6 `proposal_*`, `lock_*`, `tc_leader_proposes_on_high_qc` |
| E7 | ? | vec | ? | V6 gates; n42-rs refuses `N42_VOTE_LOG_NOSYNC` |
| E8 | ? | impl | ? | n42-rs refuses `N42_VOTE_BEFORE_SLOT`, `N42_VOTE_BEFORE_IMPORT` |
| E9 / F8 | ? | impl | ? | n42-rs `h2-consensus/src/vote_rules.rs` progress_votes_allowed off on profile 1; `--straggler-grace-ms` refused |
| E10 | ? | vec | ? | V6 preimages |
| E11 | ? | vec | ? | V6 QC/TC wire bytes, `decide_wrong_width` |
| E12 | impl | vec | ? | V6 `decide_valid`; conflict halt: gov5 g0409 (commit_conflict.go, safety_halt.go); n42-rs 5c7bc9562 (`h2-node/src/safety_halt.rs`, tests 8f3438971) |
| E13 | impl | vec | ? | gov5 g0346b anchors enforced; n42-rs V6 + V1 QC refusals + strict anchor verifier (d1efe75da); n42-26 strict-anchor range client (AM13), not reported for profile 1 |
| E14 | — | impl | ? | gov5 g0255 "finality tags aliased to latest (E14 fixed in M2)"; n42-rs split tags only on profile 1 (f31f32bc6, `h2-execution/src/settlement.rs`) |
| E15 | impl | impl | ? | AM28 shape: n42-rs main 6413d13b2 (persisted pair, `n42_equivocations`, `n42_equivocations_total`); gov5 feat/p1-j2-e15 5eb5aba9 (vote/commit_vote kinds; merge pending) |
| E16 | ? | impl | ? | n42-rs 4c818ee56 (every vote on the consensus topic), `N42_VOTE_TRANSPORT=direct` refused |
| E17 | ? | vec | ? | V6 Decide wire / snappy gossip bytes |
| F1 | impl | impl | — | gov5 g0346b; n42-rs cc71c34e2; n42-26 does not produce profile-1 blocks yet (n0505) |
| F2 | ? | impl | ? | n42-rs proposes empty blocks |
| F3 | impl | impl | — | gov5 g0346b "maxBlockBytes*0.9 - 32 KiB - header"; n42-rs `engine-types/src/payload.rs` 9/10 of the block bound (the −32 KiB term not checked here); n42-26 not producing |
| F5 | ? | vec | ? | V6 `tc_leader_proposes_on_high_qc` |
| F6 | ? | impl | ? | n42-rs 2460fa4e6: one signed proposal per (view, proposer), tested incl. a restart inside the view |
| F7 | ? | impl | — | n42-rs deferred execution + sealed own block; n42-26 not producing |
| G1 | ? | impl | ? | n42-rs `h2-net` |
| G2 | ? | impl | ? | n42-rs `h2-net` topics incl. mobileverify |
| G3 | ? | impl | ? | n42-rs `h2-net` message id |
| G4 | ? | impl | ? | V9 not published; n42-rs `gov5_gossipsub_config` |
| G5 | impl | impl | ? | n42-rs: consensus gossip decoders refuse > ~8 KiB declared length before decompressing (stricter than 64 KiB; = gov5 v4 cap), pinned by 0c1f934b2 |
| G6 | ? | impl | ? | n42-rs: no single-client protocol needed by another |
| I1 | ? | impl | ? | n42-rs `crates/n42/mobileverify`, `h2-node/src/mobile.rs` (`docs/MOBILEVERIFY_V3_PARITY.md`) |
| I2 | ? | impl | ? | gov5 g0316 "gov5 adds the repeat-parent fallback" (plan); n42-rs 9501762b0 |
| J1 | ? | impl | ? | n42-rs: `eth_config` −32004 and proof/witness refusals on a profile-1 genesis, pinned by 1486f03f4 |
| J2 | impl | impl | ? | all seven `n42_*` metrics: n42-rs 02d187fd7 (`h2_validator --metrics`); gov5 feat/p1-j2-e15 5eb5aba9 (merge pending) |
| J3 | vec | vec | vec | V8 `legacy_*` cases |
| J4 | impl | impl | impl | gov5 g0331 (AM10, incl. `--miner.gasceil`, `--block-interval-ms`); n42-rs `profile1.rs` refuse_overrides / FORBIDDEN_ENV / FORBIDDEN_FLAGS (f31f32bc6); n42-26 n0505 (AM10) |

Sync (§3 of the standard; not item ids, not counted above):

| Sync rule | gov5 | n42-rs | n42-26 | proof / where |
| --- | --- | --- | --- | --- |
| anchors enforced | impl | impl | ? | gov5 g0346b "sync anchors pinned to enforce"; n42-rs e6f4efe59, `N42_SYNC_ANCHOR` refused unless enforce; n42-26 strict-anchor client (AM13), default not reported |
| ranges committed-only | impl | impl | ? | gov5 g0346b; n42-rs 92b81a20e |
| by-hash serves proposals, miss `0x03` | impl | impl | ? | gov5 g0346b; n42-rs `RESPONSE_CODE_RESOURCE_UNAVAILABLE` (`h2-net/src/rpc.rs`) |
| range sync (`bodies_by_range/1`, AM30) | mix | mix | mix | gates 3 and 4c: members of all three clients caught up by range in mixed rounds; `/2` -> v1.1 |
| `commit_qc/1` | — | — | — | v1.1 (AM30); v1 anchors from header QCs and Decide; gov5 uses the layout only inside the 4a bundle |
| state-sync servers (`qmdb_*`, `code_by_hash`) | — | — | — | v1.1 gate 4b (AM29); v1 long absence = range pull (4c) or snapshot file (4a) |
| conflict halt on the sync path | impl | impl | ? | gov5 g0409; n42-rs 643a83949, 50202ac13 |

## n42-rs items still at `—`, `impl` or `?`, and what is missing

- **A10, B13** (impl): the carried-field check runs on the fleet but has no vector; needs V5 (gov5).
- **A17, F1, F2, F3, F7** (impl): production behaviour; proven only by gate 2. F3: compare the builder's
  budget with `maxBlockBytes / 10 · 9 − 32 KiB − header`.
- **A22** is `vec` (§10.4 table + V6), but a mixed round with the rule on has never run.
- **B7** (impl): needs V2 (gov5).
- **B15** (impl): no vector; gate 2/3 exercise it.
- **B16, C7, E5, E8, E9/F8, E16, G1-G4, G6, I1, I2** (impl): implemented; no profile-1 vector (G4 waits for V9).
- **E14** (impl): split tags only on profile 1; no vector and no round yet.
- **E15, J2, J1, F6, G5, V8, by-hash `0x03`: closed 2026-11-26** (main 47f1792b9, 70c39164d, 6413d13b2; rows above).
- **Sync:** range sync on `/1` proven mixed (gates 3, 4c; AM30); `bodies_by_range/2`, `commit_qc/1` and the
  state-sync servers are v1.1 (AM29, AM30).
- **A17, F1-F3, F7, A22, B15, E14:** production behaviour now exercised by the mixed gates 2-6 and the transaction
  re-check (txcheck2); still no dedicated vector.

## Gate 3 PASSED (2026-11-25, round gate3d, T0 08:45 EST)

Mixed catch-up on the AM27 binaries of all three clients (gov5 586e74ce, n42-rs 04ff7b45f, n42-26 follower 5679751):
heights 0..378 equal across n42-rs v2/v3, gov5's five nodes and n42-26's follower; n42-26 equal to n42-rs's
heads up to 700. Every header on the AM27 slot grid (deltas 8 x350, 32 x26, 40 x1, every non-8 inside an
absent-member window). 3a fresh join (15 blocks in 0.1 s, voting after 16 s), 3b/3d gov5 member down twice,
3c n42-rs member restarted under load (18 blocks in 0.4 s, voting after 26 s), 3e n42-26 follower from genesis.
0 block refusals, no halt, 52,248 transactions. Open, not a gate criterion: transactions entering at one
n42-rs member rarely reach the other n42-rs member (fix/profile1-tx-relay).

## Gate 4a PASSED (2026-11-25, round gate4a, T0 11:30 EST)

Snapshot join in both directions on the AM27 binaries: gov5's live bundle (P=73, CommitQC on 74) imported into an
n42-rs member, which voted after 8 s and led after 24 s; n42-rs's bundle (P=143) imported into a gov5 member,
which then voted and sealed. Heights 0..252 equal on every node, 0 refusals.

## Gate 6 PASSED (2026-11-25, round gate6c, T0 19:00 EST)

n42-26 as a producing validator (index 3) beside two gov5 validators and one n42-rs validator: heights 0..182
equal on every node; n42-26 led all of its 44 slots and every block was accepted; it rejoined after a 3-minute
outage and led again; all headers on the AM27 grid (8 x173, 32 x8, the 32 s only while a member was down);
0 refusals, no halt.

Open after gates 3-6 (block quality, not gate criteria): n42-26 does not yet take gossiped transactions into its
pool (its blocks are empty); a gov5 member that follows another gov5 member builds speculatively against a pool
that has not yet dropped the previous block's transactions (near-empty blocks); n42-rs's pool gossip ran once per
block (fixed on main cbdb5ba5d). A mixed re-check with all three fixes must show an even per-leader transaction split.

## Gate 5 PASSED (2026-11-25, round gate5b, T0 20:55 EST) — gates 1-6 all passed

100 validators in one mixed round: 30 gov5 processes (indices 0..29), 69 n42-rs keys over four shared execution
layers (30..98) and one n42-26 validator (99). Heights 0..183 equal on every dump of all three clients; all 100
validators proposed (gov5 58 blocks, n42-rs 124, n42-26 1); AM27 deltas 8 s except one 40 s at startup; every
gov5 leader counted 100/100 votes; 0 refusals, no halt. The first attempt (gate5a) stalled because gov5's
consensus-topic subscription used a 32-message queue that dropped most of a 99-vote burst; gov5 raised it to
16384 and now warns on drops. Absent-leader behaviour at n=100 is covered by the all-Rust r100x round (33 absent).

Gate 5c (2026-11-25, T0 21:37 EST, same 100-validator mix, gov5 main f7bf6b09): a gov5 leader (index 10) and an
n42-rs leader (index 40) were each absent for their view; both views ended in a TC (gov5 now publishes its own
timeouts at n=100) and cost exactly one 32 s interval each. Heights 0..176 equal on every dump, 0 refusals.

Gate 5d (2026-11-25, T0 23:00 EST): 33 members absent at once (gov5 10..19, n42-rs 40..62) for ten minutes, leaving
exactly q = 67. Heights 0..147 equal on every dump, 0 refusals, every absent member voted again after its restart.
Six consecutive absent leaders (views 57..62) cost one 464 s gap (TC backoff 24/48/96/96/96/96 s): a liveness cost,
not a safety one, recorded as a v1.1 risk. With 5c (killed leaders) and 5d, gate 5 is complete as written.

## Mixed transaction re-check PASSED (2026-11-25, round txcheck2, T0 23:45 EST)

With all three fixes in (gov5's speculative-fill rebuild, n42-rs's pool relay, n42-26's transaction_v2 ingest),
four leaders (gov5 v0/v1, n42-rs v2, n42-26 v3) sealed 158.5-161.5 transactions per block in steady state (spread
1.8%), and transactions submitted to any client's RPC were included with p90 7.2-7.4 s (within one slot); 17,602
sent, all included. Heights 0..146 equal, 0 refusals. The block-quality items opened after gates 3-6 are closed.

## Gate 4c PASSED (2026-11-26, T0 00:20 EST) — long absence by range (AM29)

Same 100-member mix. Absent 70 min under load: gov5 member 15 (with its execution layer), n42-rs layer 3 (one
execution layer + 17 validator keys) and n42-26 v99. The chain advanced 32 -> 335 meanwhile. On restart: n42-rs
caught up ~300 blocks in 18 s and voted 0.3 s later; n42-26 304 blocks in 13 s, voted at once and led block 424;
gov5 member 15 at the head 30 s after restart, voting after 27 s. Heights 0..410 equal on all eight dumps, deltas
8 x335 / 32 x74 (absent leaders) / 48 x1 (startup), 0 refusals, 45,000 transactions with 0 errors.


## v1.1 gate 4b — join by full block sync from genesis (2026-11-26, PASSED)

Mixed round T0 04:42:00 EST, genesis `genesis-gate4b.json` (sha256 ee123441…ffe14, hash 0x62829812…e9dd), gate-6 set:
gov5 v0, v1 + verifier 4 (main fe5e02ed, binary 00aa020a…, byte-identical to ecaa51f7), n42-rs v2 (main 004ac1167,
h2_validator 5326bb5e…), n42-26 v3 (64b5b10 + PR #48 + e3d22dd, c20104ef…). Load 25,800 tx, 0 errors.
Each member wiped once (keys kept, genesis re-initialised, restarted at once), one down at a time:

| Wipe | Range pulled (/2) | Served by | commit_qc/1 anchor | At head | First vote (after head) |
| --- | --- | --- | --- | --- | --- |
| n42-rs v2, 04:52:00 | 1..71, 617 KB | gov5 v1 | #71, gov5 v1 | 04:52:04.3 | 04:52:08 (4 s) |
| gov5 v1, 05:02:00 | 1..146, 1.39 MB | gov5 v0 | #146, gov5 v0 | 05:02:08 | 05:02:24 (16 s) |
| n42-26 v3, 05:12:01 | 1..220, 2.15 MB | gov5 v1 | #220, gov5 v1 | 05:12:29 | 05:13:04 (35 s) |

Headers 0..368 equal on all seven dumps (gov5 node0..4, n42-rs v2, n42-26 v3), 0 mismatches, 0 off-grid; one slot
missed (block 222, v3's own slot during its wipe). No `/1` used. The pre-run (04:02, `genesis-pre4b.json`) found the
n42-26 tail-release stall (range timer deadline slid under tx gossip; fixed in e3d22dd with tests) and the n42-rs
`/2` busy code (0x02 -> 0x04 "1000", 004ac1167).

Open for v1.1 after 4b: (a) [closed by 4b-S below] every `/2` and `commit_qc/1` in this round was served by gov5 — n42-rs and n42-26 as SERVERS to
another client are covered only by vectors and same-client loopback tests, a mixed leg with gov5 serving disabled is
still due; (b) the scale leg (long history; chain-94 shared state `gov5-work/p1scale/out/`); (c) n42-26's 35 s from head
to first vote and gov5's repeated `/2 145..146` asks are noted, not failures.

### Gate 4b-S — non-gov5 clients as servers (2026-11-26, PASSED)

AM41 note (2026-11-29, gov5 audit): this round ran gov5's `N42_SYNC_RANGE_SERVE=off` on a chain id 1144 genesis --
injection on a production chain id, pre-AM41. The results stand.

T0 05:46:00 EST, genesis `genesis-gate4bS.json` (sha256 cebbf1ed…2e3c, hash 0x86d68d21…c15c). gov5 0064ffd3
(68cdfe04…, = fe5e02ed + `N42_SYNC_RANGE_SERVE=off`, which leaves `/1`, `/2` and `commit_qc/1` unregistered) on
v0/v1/v4, so only n42-rs v2 (004ac1167) and n42-26 v3 (e3d22dd) could serve. The switch reached gov5's nodes only
after a one-by-one restart at 05:48:40-50 (gov5's harness stripped `N42_*`); nothing was served by gov5 before it.

| Wipe | Refused by (no protocol) | Range pulled (/2) | Served by | Tail anchor | First vote after head |
| --- | --- | --- | --- | --- | --- |
| gov5 v1, 05:56:01 | gov5 v0, v4 | 1..62 | n42-26 v3 | commit_qc/1 #62, n42-26 v3 | 8 s |
| n42-rs v2, 06:06:00 | gov5 v0, v1, v4 | 1..137, 1.38 MB, 1.5 s | n42-26 v3 | commit_qc/1 #137, n42-26 v3 | 3.4 s |
| n42-26 v3, 06:16:01 | gov5 v1, v4 | 1..211, 180 ms | n42-rs v2 | live QCs | 3.6 s |

Also n42-rs v2 served gov5 v4 `/2` 16..17 at 05:50 (v4's switch restart). Headers 0..287 equal on all seven dumps,
0 mismatches; no slot missed during a wipe (block 17's 80 s gap is gov5's switch restart). Load 21,000 tx (5 send
errors + 10 late receipts from that restart, all mined).

Cross-client serving now exercised in mixed rounds: `/2` gov5->both, n42-26->both, n42-rs->both; `commit_qc/1`
gov5->both, n42-26->both. n42-rs as a `commit_qc/1` server to another client is still covered only by the gov5
vectors and same-client loopback tests. Notes (not failures): gov5's client retries a protocol-refusing peer ~10
times in a second (gov5 todo); n42-26's e3d22dd has no serve-side log for `commit_qc/1`.


v1.1 releases (2026-11-26): gov5 main fe5e02ed (node binary 00aa020a…, byte-identical to ecaa51f7; the serve switch
`N42_SYNC_RANGE_SERVE` is on branch 0064ffd3); n42-rs main 004ac1167 (sync v1.1) + docs; n42-26 main 053b4f6 (PR #48,
tree = e3d22dd, gate binary c20104ef…; follow-ups in PR #49: commit_qc/1 serve log, deferred-check timing).

### v1.1 scale leg S1 — heavy history, every client rejoins from genesis (2026-11-26, PASSED)

T0 06:42:00 EST, genesis `genesis-scaleS1.json` (sha256 92161d53…7f57), gate-6 set, binaries as gate 4b (gov5
fe5e02ed, n42-rs 004ac1167 — before the catch-up/memory merges — n42-26 e3d22dd). gov5 load 150 tx/s for 6 h 50 m:
3.67M transfers, ~1,200 tx and ~140 KB per block, 0 send errors. Headers 0..3129 equal on every dump (gov5 node0..4,
n42-rs v2, n42-26 v3), 0 mismatches; missed slots only the wiped member's own slots during its wipe.

| Rejoin from genesis | Blocks / txs / bytes | Restart->head | blocks/s | tx/s | MB/s | Peak RSS (catch-up) | Datadir | Vote after head |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| n42-rs v2, 12:42 | 2,699 / ~3.24M / 379 MB | 66.5 s pull | 40.6 | ~49k | 5.7 | EL 2.42 GB + val 0.42 GB | 1.43 GB | ~9 s |
| gov5 v1, 13:02 | 2,840 / 3.40M / ~400 MB | 110.6 s | 25.7 | 30.7k | 3.6 | 4.0 GB | 4.1 GB | 15 s |
| n42-26 v3, 13:22 | 2,983 / 3.58M / 419 MB | 66.9 s | 44.6 | 53.5k | 6.3 | 2.86 GB | 4.5 GB | 29 s |

All three are execution-bound (fetch is pipelined and small: gov5 served 2,726 blocks / 384 MB to n42-26 in ~2 s).
Steady RSS under load at ~3k blocks: n42-rs 2.6 GB (EL 2.38 + val 0.22, pre-memory-work binary), n42-26 2.80 GB
(grows with state, not a leak); gov5 not measured in S1 (its earlier "~0.4 GB" was retracted, see P50). Catch-up and memory work continues per AM31 as idle-time items (n42-rs main 535bbe121 and
c3e028040 carry the first steps; re-measure on this history).

### P50 — 30 min under S1-shaped load, current binaries (2026-11-26 13:59-14:34)

gov5 22bee6b3, n42-rs main ffe484787 (profile-1 memory defaults, catch-up step 2, explorer RPC), n42-26 6d0ea9b (PR #50,
sender cache for the pre-import check). Headers 0..243 equal on all 7 dumps; 267.9k tx, 0 errors. RSS under the
same load (1,200 tx/block):

| Client | Start | End of load (block ~240) | Trend |
| --- | --- | --- | --- |
| n42-rs (EL + validator) | 369 MiB | 571 MiB (505 + 66) | slowing (+~30 MiB / 5 min at the end) |
| gov5 | 154 MiB idle | 960-1017 MiB | +~120 MiB / 5 min, no plateau; 116-120 MB decoded block txs in heap (gov5 checking the bound) |
| n42-26 | ~785 MB at 17 min | 1.01 GB at 34 min (~259 blocks) | same as S1 at equal time (739 MB at 17 min); PR #50 adds no memory (fixed 131k-entry sender cache) |

n42-26 pre-import vote: 56 % of follower views (S1 old code 35 %); the check now ends 2.0 ms after block data (was
~20 ms); the rest lose to Decide on localhost (2f+1 in ~3 ms without v3) — no liveness effect.


### 4b-R — n42-rs catch-up defaults in a mixed round (2026-11-26 15:25-16:57)

n42-rs main 9f9713306 (lazy QC screening + batch import on by default, parallel QC screening; n42 7f22a41a…,
h2_validator d3ea377b…), gov5 22bee6b3, n42-26 6d0ea9b. Genesis gate6/genesis-g4bR.json (sha256 0a271bd9…,
hash 0x3fe4571d…). **Headers 0..623 equal on all 7 dumps, mismatch 0**; 733k tx, 0 send errors.

- n42-rs v2 could not start at T0: gov5's separate memory A/B held 31700-31703, and v2's body channel is its
  libp2p port + 1000 (31702). The chain ran on three members until 15:36; gov5 keeps 31700-31799 free from now on.
- 15:36:17 v2 fresh: 1..35 pulled (commit_qc/1 anchor from gov5 v1), first vote 15:36:20.
- 16:30:09 v2 wiped again, fresh pull of 1..439 heavy blocks (~1.2k tx, 148 KB each; 65 MB): **4.43 s = 99 blk/s**
  (S1, old build: 40.6), 5 requests, checked=18 of 439 (lazy), 0 faults, 0 disconnects. Served by gov5 v0/v1/v4
  (16 requests) and n42-26 v3 (385..439). EL 782 MiB + validator 87 MiB right after.
- gov5 and n42-26 logged no refusal, score change, rate limit or INVALID caused by v2's requests.
- Open (catch-up step 4): batch import did not engage on these heavy blocks (437 forkchoices), and after the
  pull v2 refetched the unanchored tail block 440 three times; first vote 16:30:44, 28 s after the pull
  (S1 old build ~9 s; within M3's 60 s).
- n42-26: pre-import votes 272 of 475 follower views (57 %); RSS 1.69 GB at 92 min (same trend as S1).
  gov5: RSS 1.6-1.8 GB on main (512-block cache full); fix/p1-steady-rss plateaus ~650 MB RssAnon (owner merge pending).

### 4b-R2 — re-check on n42-rs main e8db589e5 (2026-11-26 18:28-19:10)

n42-rs main e8db589e5 (memory step 2, byte-budgeted pull, live commit anchors the pulled tail; n42 a6080183…,
h2_validator 9bef0215…), gov5 22bee6b3, n42-26 6d0ea9b. Genesis gate6/genesis-g4bR2.json (sha256 35e7b1f6…,
hash 0x3a4c3076…). **Headers 0..296 equal on all 7 dumps, mismatch 0**; 322k tx, 0 errors; no missed slot at the wipe.

- n42-rs v2 under ~150 tx/s (EL / validator MiB): 182/42 at start, 354/50 at 12 min, 447/51 at 24 min,
  469/51 at 28 min — about 520 MiB in all (P50 on ffe484787: 571 MiB at 30 min).
- 18:58:01 v2 wiped; fresh pull 1..221 heavy blocks (29.3 MB, 4 requests of ~8 MB under the 32 MiB budget) in
  1.96 s = 112 blk/s, anchored by n42-26 v3's commit_qc/1; **first vote 18:58:08, 1.5 s after the pull**
  (4b-R: 28 s). gov5 served 277 blocks / 24.5 MB in one request per node; no refusal, score, rate limit or
  INVALID caused by v2 on gov5.

### Q1 — n42-rs as the only `/2` + `commit_qc/1` server (2026-11-26 20:45-21:17, PASSED)

AM41 note (2026-11-29, gov5 audit): this round ran gov5's `N42_SYNC_RANGE_SERVE=off` on a chain id 1144 genesis --
injection on a production chain id, pre-AM41. The results stand.

Genesis gate6/genesis-q1cqc.json (sha256 a9b1c0ed…, hash 0x04669856…). Binaries: gov5 5464ee6e with
`N42_SYNC_RANGE_SERVE=off` on every gov5 node (checked in /proc environ and the "range serving disabled" line;
gov5 served 0), n42-rs main e9f15edc4 (n42 1a7ba3fa…, h2_validator 1ee5fe72…), n42-26 80ecf52.
**Headers 0..203 equal on all 7 dumps**; 232k tx, 0 errors.

- **20:53, n42-26 v3** (an accidental live-datadir wipe on n42-26's side, which disturbed its window 20:45-20:53):
  - `/1` asked of gov5 v1 and v4, refused because serving was off;
  - `/2` 1..56 from n42-rs v2 in 66 ms;
  - **`commit_qc/1` for #56 from n42-rs v2 (QC 151 B + 1 header) anchored the tail**;
  - caught up to head 58 with 0 faults, first vote 20:53:56.
- **21:05:30, gov5 node4** (non-validator, wiped while n42-26 v3 was down 21:05-21:09):
  - one `/2` request 1..145 at 21:05:42, served by n42-rs v2 (peer 16Uiu2HAm5qn… in v2's log);
  - its tail was authorised by the live Decide it followed, so no `commit_qc/1` was needed;
  - reached the wipe-time head in 13.4 s.
- No refusal, score change or INVALID naming v2 on gov5.


## AM36 smokes smk / smk2 (2026-11-27)

Gate-6 set (gov5 v0, v1 + verifier, n42-rs v2, n42-26 v3), 25 min each, ~150 tx/s (gov5 loader).
- smk (02:50 EST): gov5 fix/p1-validate-then-forward (78c76e2e) and n42-26 PR #58 (10952c3) on AM36;
  n42-rs on the AM35 branch (forwarding decode-only). Headers 0..168 equal on 7 dumps; 178k tx, 0 errors;
  0 Reject on gov5 and n42-26 (74,157 messages received on n42-26), no peer penalised.
- smk2 (03:25 EST): all three on AM36 (n42-rs integ/p1-am35-am36 7e9e3c165). Headers 0..165 equal on 7 dumps;
  178k tx, 0 errors; 0 Reject / 0 Ignore on every client, no peer penalised. PASS.

## E9 mixed whole-set SIGKILL gate, run e9g (2026-11-27 04:05 EST)

Gate-6 set under ~150 tx/s: gov5 v0, v1 + verifier (vtf-78c76e2e: AM35 + AM36), n42-rs v2 (integ/p1-am35-am36
7e9e3c165), n42-26 v3 (PR #57 72facd3, AM35 only). Watcher `e9-watch.sh` wrote `am35-trigger/e9-<n>`; each
client's killer SIGKILLed only its own members (n42-rs 2-9 ms after the trigger, n42-26 8-12 ms, gov5
45-232 ms) and restarted them with the same datadirs at trigger + 5 s (gov5 + 7.1 s).

| kill | trigger | restart height | recovered (+3 on all five ELs) |
| --- | --- | --- | --- |
| 1-5 | a commit line (gov5) | 17, 25, 34, 43, 51 | 48, 65, 23, 48, 63 s |
| 6, 8, 9 | n42-rs follower's AM35 release line | 60, 77, 86 | 23, 65, 23 s |
| 7 | gov5 follower's held commit vote | 69 | 48 s |
| 10 | gov5 follower's held commit vote | 94 | gov5 + n42-rs: yes (94 -> 103); n42-26 v3: EL stuck at 95 |

- Kill 10 on n42-26 v3 (its diagnosis): v3's durable lock lagged the commit when it committed by Decide
  without its own R2, so every snapshot save was refused; after the kill its snapshot (block 91) was below
  reth's persisted head (94), catch-up sent a forkchoice below the head ("too deep reorg") and later
  children were refused as parent-unknown. Consensus safety unaffected; the chain went on. Fixed in n42-26
  272ca33 (lock raised to the commit QC; snapshot saved before the finalize forkchoice); the suffix
  re-admission on recovery is a second, separate n42-26 fix.
- No committed block lost on any gov5 member (each member's last commit before every kill is canonical).
- Headers: 0..95 equal on 8 dumps (n42-rs, gov5 x6, n42-26); 0..112 equal between n42-rs and gov5 x3.
- n42-rs: 10/10 recovered on 7e9e3c165. The gate as a whole is rerun as e9h (05:00 EST) with n42-26 272ca33.

## E9 gate PASSED: rerun e9h (2026-11-27 04:50 EST)

Same shape as e9g with n42-26 v3 on PR #57 272ca33 (AM35 + lock-lag fix + main with #51/#58); gov5
vtf-78c76e2e (= gov5 main 78c76e2e), n42-rs integ/p1-am35-am36 7e9e3c165. Ten whole-set SIGKILLs: kills 1-5
on a commit line, kills 6-10 on a follower's commit-vote release (gov5 held-commit-vote line x3, n42-rs AM35
release line x2). Kill latency after the trigger: n42-rs 1-7 ms, gov5 4-11 ms, n42-26 4-12 ms.
- Every kill RECOVERED: all five ELs +3 past the restart height (14, 23, 31, 40, 48, 57, 65, 74, 82, 91) in
  48 or 63 s.
- No committed block lost: every gov5 member's last commit before each kill is canonical.
- Headers 0..104 equal on 5 dumps (n42-rs v2, gov5 node0/1/4, n42-26 v3).
- Result: AM35 gate passed for all three clients. n42-rs merged integ/p1-am35-am36 into main as 9b373ce00
  (code identical to 7e9e3c165) under the owner's pre-approval.

## mem7 — 7 h mixed memory round (2026-11-27 22:00 - 11-28 05:00 EST, PASSED)

Seven members on the three mains (n42-rs 9b373ce00 member 2; gov5 78c76e2e members 0, 1, 4;
n42-26 134a6df members 3, 5, 6), genesis `gate6/genesis-mem7.json` (hash 0xabfce178...),
8 s blocks, 150 tx/s. Height 3,132 at the end, no halt, 2 timeouts and 0 refusals on
member 2 for the whole round. Headers 0..3,128 are identical on six dumps (n42-rs node 2,
gov5 nodes 0/1/4, n42-26 validator 3 twice); 0 mismatches.

Memory, MiB, last sample of each hour (hour 1 = 22:00-23:00):

| process | 1 | 2 | 3 | 4 | 5 | 6 | 7 | last 3 h |
|---|---|---|---|---|---|---|---|---|
| n42-rs EL RSS | 663 | 1,004 | 1,065 | 1,109 | 1,102 | 1,128 | 1,150 | +48 (16/h) |
| n42-rs validator RSS | 56 | 56 | 57 | 58 | 56 | 56 | 54 | flat |
| gov5 node0 RSS / anon / heap | 1,160/740/468 | 1,589/813/403 | 2,014/882/555 | 2,388/900/607 | 2,796/963/810 | 3,130/969/616 | 3,486/987/673 | anon +24 (8/h) |
| gov5 node1 RSS / anon / heap | 905/519/439 | 1,300/596/356 | 1,669/647/407 | 2,021/673/307 | 2,401/735/550 | 2,705/744/476 | 3,021/754/551 | anon +19 |
| gov5 node4 RSS / anon / heap | 1,047/627/453 | 1,477/701/328 | 1,875/742/479 | 2,252/765/564 | 2,633/799/395 | 2,978/816/415 | 3,327/826/514 | anon +27 |
| n42-26 v3 RSS | 1,299 | 1,878 | 2,159 | 2,393 | 2,609 | 2,732 | 2,792 | +183, slowing (123, 60/h) |

- **n42-rs (B7):** the EL levels off near 1.1 GB; the validator is flat. The residual growth is
  RocksDB's flushed-memtable history (the 11-28 heap rounds, `docs/P1_MEMORY.md`): the
  history tables flush every 10-20 min at 128 MiB and keep up to two flushed memtables each.
  With `N42_ROCKSDB_MEMTABLE_MB=128` (profile-1 default on `perf/p1-memtable-default`) the
  EL is flat ~515 MiB after 45 min at the same load. No allocation on the import/execution
  path grows once the RPC caches are full.
- **gov5:** RSS rises ~350 MiB/h, but almost all of it is file-backed (mapped database pages,
  reclaimable); anonymous memory rises 8-9 MiB/h at the end and the Go heap is flat
  (300-800 MiB, GC cycles). gov5's own report: 3,714,125 tx sent, 0 errors, 74k receipts checked
  (0 not-ok), 0 refusals, no node down; top heap items on v0 at the end (504 MiB in use):
  receipt cache 94, sender cache 93, QMDB in-memory index 52 (grows with the ~372k accounts
  created), mobileverify packet cache 25 MiB; heap profiles in `p1mixed/mem1/run/heap-node*.pb.gz`.
- **gov5 file-backed RSS closed (B4, 2026-11-28):** gov5 main 4bf26dc8, four validators in one
  cgroup, 6 x 25 tx/s for 40 min on CPUs 128-191 (`catchup/memmap/memmap.log`): every datadir
  mapping is 100% Private_Clean, 0 dirty; `memory.reclaim` dropped the cgroup's file pages
  1,058 -> 0 MiB at once with anonymous memory unchanged (2,849 -> 2,848 MiB); `memory.high` =
  anon + 256 MiB for 6 min under load held file pages at ~235-275 MiB, anon flat, 0 OOM, the
  chain kept committing (573 -> 633), 0 failed receipts. mem7's +350 MiB/h is clean MDBX page
  cache, not a leak; RssAnon is the gov5 number to watch.
- **n42-26 (B5):** growth falls each hour (+579, +281, +234, +216, +123, +60 MiB) and reaches
  ~2.8 GB; plateau in reach, not yet flat. Its PR #56 A/B shows the remaining growth is not
  RocksDB.

## gov5 main 4bf26dc8 — sync-pipeline stall fix (2026-11-28, owner-approved)

gov5 main fast-forwarded 78c76e2e -> 4bf26dc8 (71d0d552 sync-pipeline stall fix + 4bf26dc8).
No wire or consensus change. Re-test (fresh node from genesis against four gov5
validators, 233-242 blocks, 269k tx, 0 header mismatches): serial sync 5.7 s (41 blocks/s);
`N42_SYNC_PIPELINE=1` on 78c76e2e stalls at head 62; on the fix 5.2 s (46 blocks/s), in
both enforce and observe mode. A whole gov5 fleet restarted on its old datadirs now
advances (244 -> 267 in 4 min): the "restarted fleet stalls at head" item is closed.
Next mixed round: gov5 members on >= 4bf26dc8 (`p1mixed/bin/n42-p1.main-4bf26dc8`),
n42-rs member on main >= b6c13bdb7 (profile-1 RocksDB memtable default).

## gc1 — closing mixed round on three post-AM35 mains (2026-11-28 09:00-11:00 EST, PASSED)

Binaries: n42-rs main 6504495a4 (memtable default + small apply; h2_validator sha 9f3192bc863c81e5), gov5 main
5ddf409d (sha c24601d1), n42-26 main 9b75e13. Shared CPUs 192-255. Load 6 x 25 tx/s (gov5 generators),
~1.01M transactions, 0 send errors, receipt checks 20,188 with 3 not-ok. 95 min memory window, then one member of
each client wiped and rejoined from genesis by range (n42-rs v2 T+95, gov5 v4 T+100, n42-26 v6 T+105).

Headers 0..855 equal on 7 dumps (n42-rs v2 after its rejoin, gov5 v0/v1/v4, n42-26 v3/v5/v6). n42-rs: 0 halts,
0 refusals, 1 view timeout (at start). gov5: 0 BAD BLOCK / vote-gate refusals.

Memory over the 95 min window (RSS, MiB):

| Client / member | T0 | T+30 | T+60 | T+90 | last 30 min |
| --- | ---: | ---: | ---: | ---: | ---: |
| n42-rs v2 EL | 172 | 458 | 546 | 563 | +17 |
| n42-rs v2 validator | | | | 58 | flat |
| gov5 v0 (anon) | 146 | 676 | 761 | 794 | +33 |
| gov5 v1 (anon) | 152 | 655 | 743 | 794 | +51 |
| gov5 v4 verifier (anon) | 119 | 350 | 410 | 450 | +40 |
| n42-26 v3 | 73 | 693 | 1,012 | 1,175 | +163 |
| n42-26 v5 | 54 | 686 | 1,004 | 1,164 | +160 |
| n42-26 v6 | 38 | 682 | 1,005 | 1,159 | +154 |

n42-rs's EL ends the window at 563 MiB against 1,150 MiB at the end of mem7 (pre-default), and grows 34 MiB/h at
the end of the window. gov5's file-backed RSS (v0 1,179 at T+115) is reclaimable mmap (B4); anon follows mem7's
first two hours. n42-26's slope is reth's EthStateCache (B5): 9b75e13 does not carry PR #62.

Rejoin from genesis by range, under load:

| Member | Blocks | Catch-up | Rate | First vote / commit after restart | Peak memory |
| --- | ---: | ---: | ---: | --- | --- |
| n42-rs v2 (T+95) | 708 (98 MB) | 6.77 s | 104.5 blk/s (new_payload 6.5 s, fetch 2.0 s overlapped) | vote 23 s | EL 605 MiB at T+115 |
| gov5 v4 (T+100, verifier) | 743 | 21.9 s | 33.9 blk/s | first live commit 20 s (non-voting) | HWM 998, anon 661 MiB |
| n42-26 v6 (T+105) | 779 | 13.6 s (15:45:04.0 -> CaughtUp 15:45:17.7, head 782; restart to caught up 16.1 s) | 57 blk/s | n/a (follower, no validator key; caught up at head 782 16.1 s after restart, then followed the head) | 1,358 MiB |

Each member caught up with 0 range faults and then followed the head. n42-26's three header files (0..856) are
byte-identical; the 10:45 guard picked v6 (v3 not wiped).

## e9i — closing mixed E9 rerun on the three final mains (2026-11-28 23:00-23:23 EST, PASSED)

Set: 4 validators (0-3, n = 4, quorum 3) on five nodes; gov5 node 4 is a non-validator follower (record
corrected 11-29: the genesis lists validators 0-3 only). gov5 members 0, 1, 4 (main 5ddf409d), n42-26 member 3 (final main 76dc0b10, binary
n42-node-final6465 sha256 470708ea...), n42-rs member 2 (main 5d2fbc2c9 code, bin-am37fix h2_validator
486122baa300195f). Genesis genesis-e9i.json (the gate3b genesis, timestamp only), hash 0x486b0407...dddb.
CPUs 192-255, 150 tx/s load. Ten timed whole-set kills (SIGKILL of every member of every client, restart
5-7 s later, same datadirs): T1 = kills 1-5 on a commit, T2 = kills 6-10 on a released or held commit vote,
triggers spread over all three clients' logs (gov5 4, n42-rs 4, n42-26 2). Kill latency 3-6 ms (n42-rs),
4-9 ms (gov5).

Result: 10/10 RECOVERED without operator action, 48-65 s from restart to a new commit on every member
(one or two view timeouts); heads equal after each kill; final height 104 on all five; headers 0..104
byte-equal across all five members' dumps (rs v2, gov5 nodes 0/1/4, n42-26 v3; 105 heights, 0 differing);
refusals 0 on every client; 11 gaps > 8 s, all inside kill windows; no off-grid timestamps. AM37 item D
(mixed E9 rerun after the n42-rs and n42-26 recovery changes) is closed.

## e8282 — EIP-8282 cross-client state-root round (2026-11-28 23:55 - 2026-11-29 00:21 EST, PASSED)

Set as e9i (4 validators 0-3, quorum 3; gov5 node 4 a non-validator follower): gov5 members 0, 1, 4 (5ddf409d), n42-26 member 3 (76dc0b10 final6465), n42-rs member 2
(fix/eip8282-native-gate 65fdd0588). Genesis genesis-e8282.json (hash 0x171b139c...8249): the gate3b genesis
plus code with nonce 1 at both EIP-8282 predeploys (no storage, so gov5's genesis-storage bug is not involved)
and two funded EOAs. No kills; gov5's 150 tx/s background load. 60 pairs of fee-paying calls (one every 20 s)
to the deposit (184-byte input) and exit (48-byte input) predeploys.

Result: headers 0..173 byte-equal on all five members (stateRoot and requestsHash included; gov5's three
continue to 188 after the others stopped); requestsHash = sha256("") on every block; the exit predeploy's
queue counters (slots 1 and 3) read 1, 29 and 60 after pairs 1, 30 and 60 on every client and were never
drained, so no client made the exit system call; refusals 0. Notes: the deposit calls left no storage on any
client (equal across clients; the calls reverted on the contract's own input checks, not investigated further),
and the keyless pre-155 factory transaction was mined in block 9 on every client (pre-155 acceptance holds) but
failed with all 100,000 gas used: under EIP-8037 a contract creation needs far more than the fixed gas of
Nick's transaction, so the EIP-7997 factory cannot be deployed keylessly on Profile 1. Merged n42-rs's gate
into main after this round.

## Constructor-written slots in the QMDB write set (2026-11-30) -- rs CLOSED

Trigger: gov5's replay-v2 dropped slots a constructor stored in a contract's creation tx from the QMDB write set
(it wrote plain state per tx and read its own write back as the pre-block value; 14 slots in 4 contracts, roots
wrong from block 7.71M; gov5 re-replays behind a mandatory plain-vs-QMDB scan gate). gov5's node paths use a
no-op writer per tx. n42-58 asked each client to prove its write set.

n42-rs: no such path. Every path turns the execution bundle straight into QMDB ops (`crates/n42/qmdb-reth/src/changes.rs`,
`changes_from_bundle` / `encode_account_pieces`): each slot of `BundleAccount.storage` from its present value, zero as
a delete, nothing filtered on the original value, nothing read back. Pinned by
`crates/n42/engine-types/src/parallel_build/tests/constructor_slots.rs` (main `fb8f89e13`, approved by n42-58):
real EVM execution and bytecode, Prague and Osaka, constructor-only / rewrite plus new slot / zeroed in the same
block, on the stock import, the leader's executor and evm2 batches, and the follower import; ops equal on every
path, a zeroed slot never stored as zero, leaves and proofs equal to the plain state, and the root equal to one
built through `twig_core::qmdb_compat` alone. Mutations (skip a new account's storage; skip slots whose original
value is zero) make it fail.

Side finding (safe): when leading batches credit the future contract address and the serial tail then creates the
contract, the graft fold refuses (`FoldRefused::SerialStorage`, `crates/n42/engine-types/src/graft_fold.rs:274`) and
the block falls back to the serial path on the leader (`finish_or_rebuild`) and the follower. The test pins the
refusal. Not run end to end: the `N42_OUTPUT_SHARDS` leader path (read: no drop) and `BasicBlockBuilder::finish`
itself (same executor and ops call). The cross-client devnet part runs in the CP1 snapshot-join devnet with n42-26
(a deploy with constructor SSTOREs, a rewrite and a zeroing, checked by `eth_getStorageAt` on both clients).

## Decisions of 2026-11-30 (n42-58, under the owner's delegation "等我决定的你来仔细评估决定")

- **v1.4 ADOPTED** at `docs/v14-spec-draft` `20dc9b60f` (V14-1 signed view reports, V14-2 signed justify, V14-3
  failed-aggregate cache, the AM43 erratum), conditional on gov5's vector re-check; any mismatch sends it back to
  draft. n42-26 re-checked the vectors with no mismatch (`test/v14-draft-vectors` `24774b6`). Implementation:
  V14-1 and V14-3 now (Profile 1); V14-2 waits for Profile 2. v1.4 is not part of the testnet cutover: the testnet
  launches on the v1.3.1 trio, and v1.4 follows as an upgrade after its own mixed round.
- **Testnet** (`docs/TESTNET_V13_UPGRADE.md` section 6):
  - O-3: chain id 1144 and the 1.2 layout, with the public RPC and explorer on a gov5 follower.
  - O-5: the old chain's archive is kept at least 90 days, then reviewed.
  - O-2: T0 is a working day at least 3 days after the hosts (O-1) are delivered, outside any performance window,
    proposed by n42-rs and confirmed by n42-58.
  - O-7: conditional GO for the cutover once O-1, the runbook cleanup, phase K and every pre-T0 check are done.
- **v1.5 item 1** (legacy fresh-datadir floor) is deferred to the v1.5 design, with no change to legacy chains now.
- **CP1** (`docs/cp1-checkpoint-start`): the Profile-1 checkpoint start for the replay-data mixed round is drafted,
  ruled and under cross-client review. rs is implementing a streaming v2 import (`feat/cp1-streaming-import`).

## tr1 / tr1c -- testnet runbook rehearsal on the deploy trio (2026-11-30, PASSED)

The runbook (`docs/TESTNET_V13_UPGRADE.md`) run verbatim on the binaries that deploy: gov5 `9d2c521a`
(`981a96ae…`), n42-26 `1e35881` (`7dfb6dc4…`), rs main `cc2b119c3` (`n42` `962c8a23…`, `h2_validator`
`59b5bacf…`). Five members (gov5 {0}, rs {1,2}, n42-26 {3,4}), a phase-G genesis of chain 1144 cut by
`scripts/p1-testnet-genesis.py` (G4 hash `0xdeb0945f…f597e3` on all three clients), every key file 0600, each
client starting its own members with the phase-S command.

- **tr1 (14:05-14:37 EST).** First start at floor 0, 159 commits on all five, a gzip JSON-RPC request equal to
  the plain one, then a whole-fleet SIGTERM and a restart without the floor (C7). rs and n42-26 restored from
  their journals (view 163). gov5 member 0 did not restart: its own round script died under `set -u` before
  exec, so that leg was VOID for gov5. A copy of its datadir, started to check C7, stayed up because the kill
  reached its `setsid` wrapper. With the member's key it sent Timeouts in views 163 and 212 and nothing else.
  gov5 and n42-26 header dumps agree at 0..161.
- **tr1b (14:55).** VOID: n42-26 was blocked at a prompt, so three of five could not reach quorum.
- **tr1c (19:37-19:51).** All five restarted from their tr1 datadirs, no floor anywhere except gov5 member 0 at
  214 (fleet view + 2, because the copy's Timeouts were outside its journal). Restores:
  - rs 1/2 at view 212;
  - n42-26 3/4 at view 212, `(journal vote clocks only)`;
  - gov5 0 at view 163, effective floor 214; its only refusals were its own votes at 213 and 214.

  No abstaining lines. Heights went from 205 to 288 (83+ commits after the restart). All five RPCs answered, and
  headers 0..288 (hash, stateRoot, miner) were equal on all five, with 25,258 transactions. 0 panic, refusal,
  twig-metadata or ERROR lines on any client. Every member stopped on SIGTERM within 2 s with its ports freed.
- **Runbook changes from the rehearsal:**
  - S6 (one key, one process; check ports, key and datadir holders before every start; floor = fleet view
    + 2 for a key that may have signed elsewhere);
  - S7 (stop the node's own pid, not a wrapper's);
  - C7's per-client journal-restore lines;
  - section 4's C7 proof;
  - the rs binary rows;
  - the phase K/S fixes from the gov5 and n42-26 reviews.

## mxv131 -- v1.3.1 closing mixed round (2026-11-30 11:50-13:24 EST, PASSED)

The combined v1.3.1 round: the paper-check fixes and AM44 on all three clients, plus the live QMDB restart cases
(W: whole-fleet SIGTERM, B: whole-fleet SIGKILL after a twig sealed by blocks). PASS, final (n42-58, 2026-11-30,
after n42-26's own report). Plan: `audit-notes/devnet/v131-mixed-plan.md`; output `devnet/mxv131.out`,
`devnet/mxv131/legs.log`. Layout gov5 {0}, rs {1, 2}, n42-26 {3, 4}; A-type genesis (the mxc genesis + 2,800
funded accounts, twig 0 full at genesis), chainId 4242, sha256 `90dbeb3a…46d4f2`, genesis hash `0x9e79b2f0…eed52811`
on all three.

Tested builds (the v1.3.1 builds):

| Client | Commit | Binary sha256 |
| --- | --- | --- |
| gov5 | main `9d2c521a` (v1.3.1c) | `n42-main-9d2c521a` `981a96aee8d9ec321ce2cc2caf92a715082965774f8ff1233de03395007d6379` |
| n42-rs | fix/v131-paper `843fc3cae` (code `f14960773`), merged into main as `f5caf8b85` | `n42` `67948cb88dbf6fff4aa02425b8baeae9e931b06ae29f6d4647f21db7fb42fa16`, `h2_validator` `12240aaa8d5e2215a032c963ce9a42877033f72b4cc53f5c482a2c2c76eb0a2c` |
| n42-26 | `1e35881` (fix/v131-consensus `20f82ca` + main `546e08e`, #89) | `n42-node-v131-1e35881` `7dfb6dc42aa6b381e36cbe89d56fad2bc99c918b93f54ea55dcb1b90a012c714` |

| Leg | Result |
| --- | --- |
| Capture checks | gov5 0 PASS, n42-26 3 PASS, rs 1 INCONCLUSIVE (the fleet moved < 2 blocks); bypass checks clean |
| C (AM38 hidden lock) | PASS, v = 68 |
| J-rs / J-n26 / J-gov5 (AM33(b) f+1 join) | PASS, v = 199 / 256 / 317 |
| K-rs / K-gov5 / K-n26 (AM38 item 9 restart) | PASS: restored >= entered 375/375, 428/428, 487/487; 0 entry-journal failures |
| W (SIGTERM, all five, restart at +79m) | PASS: every process exited on SIGTERM (rs within the 45 s wait, gov5 2 s, n42-26 63-64 ms), no forced kill; QMDB opened clean on all; first block restart + 3 s |
| B (SIGKILL, all five, restart at +87m; rs m1 next_slot 52,846 > genesis 2,842 + 2,300) | PASS: QMDB opened clean on all (gov5 nextSlot 53,242), 0 twig-metadata/inconsistent/panic lines; first block restart + 3 s |

End checks: block hashes 0..634 equal on all five RPCs (n42-26 exported headers 0..641); txhash 155,848/155,848;
miner == leader(header.view) on 1..634; 0 not_proposer_block / leader-match refusals; requestsHash ok; receipts
0 missing of 119,857; 0 proxy BYPASS lines; W/B restart windows 52-58 s with 0 blocks pulled after the first answer.

Accepted with its root cause (n42-58, no re-run): the gov5 leader check failed on one view. gov5 led view 430
3 s after its K-gov5 restart and sent no proposal: its miner starts the worker only after the first
downloader-finished event plus a fixed 5 s sleep and drops a build trigger that arrives earlier
(internal/miner/miner.go:121-128). Pre-existing, one view lost to a timeout, no safety effect. The lost leader
builds in views 200 and 375 were rebuilt in the same view (the passive-apply race already on the v1.4 list).

## v1.3 closure (2026-11-30) -- v1.3 CLOSED

v1.3 is CLOSED (n42-58, 2026-11-30): all three final builds are merged into their mains and their binaries match
the builds the matrix tested.

The C leg passed on 2026-11-30 04:47 EST (n42-58's final ruling, after gov5's header dump: 0..171, 0 diffs),
the last gate of the v1.3 scope freeze. Final builds:

| Client | Final v1.3 build | State |
| --- | --- | --- |
| n42-rs | main 36b3e67c8 (int/c-leg-rs = fix/v13-am33b-item9-proposer + feat/devnet-netfault-proxy) | main fast-forwarded to it 2026-11-30; the docs and the rule-scoped proxy merged on top (40073678b, no code change to the node) |
| gov5 | main 8a6f44d9 (fix/p1-am38i9-am33b-r2: AM38 item 9 journal, AM33(b) join, lost-leader-build rebuild) | merged 2026-11-30 04:47 |
| n42-26 | main b549b3fa5 (PR #88 = #86 + ef7b0fc + a devlog commit; differs from the tested ef7b0fc only in docs, binary sha256 34a2f723…fb4d) | merged 2026-11-30 with its owner's go |

Gates of the scope freeze and where each was proven:

| Gate (scope freeze, 2026-11-29) | Round(s) | Result |
| --- | --- | --- |
| E7a: no vote in v after one's own Timeout(v) | mxclose2 | PASS |
| AM42 items 1, 3, 4, 5 (re-check, own Timeout kept, back-off reset, entry order) | mxclose2 (rejoin: head -> first vote within the AM42 bound) | PASS |
| AM43 interim (operator floor or abstain; partial journal refused) | mxclose2 (re-floor step) | PASS |
| AM39 (config digest in extraData), AM40 (genesis set permanent), AM41 (offline guards) | mxb7 (AM39 genesis accepted by all three), mxclose2, C leg (every round on an AM39 genesis) | PASS |
| A3 quorum q = n - f, A ratios | mxa1, mxa2, mxa3r, mxa1dep | PASS (mxa3 VOID by item 17, closed by mxa3r; mxa1dep PASS, n42-58, 11-29) |
| D: boundary leaders, set-change refusal, catch-up across an epoch | mxd1, mxd2, mxdcu | PASS (mxd2: hashes 0..396 equal on five; mxdcu PASS, n42-58, 11-29) |
| B7 on chain 1144 with an AM39 genesis | mxb7 | PASS (n42-58, 11-29), under the amended mixed-round bounds: k x base + slot for k consecutive dead leaders (AM33 g=3), restart + re-broadcast + base + slot for a quorum restored by a restarted member; txhash 99,179/99,179 |
| AM38 hidden lock (item 1), header-view range (item 6), restart state (item 9); AM33(b) f+1 join | C leg: mxc2 (C, K-gov5), mxc3 (K-rs, K-n26), mxc4b (J-rs, J-n26, J-gov5) | PASS |
| Closing mixed AM37 round on the three final mains | mxclose2 (headers 0..426 equal on five, txhash 86,156/86,156, rejoin head -> vote rs 7.97 s / gov5 15.96 s / n42-26 15.9 s) | PASS (n42-58, 11-29 22:50) |

Deferred to v1.4: see "DEFERRED to v1.4" in the scope freeze below (AM42 item 2 re-broadcast and the consensus_msg
transport, AM43's signed status extension, the B7 late-timeout variant, B10 and group E), plus the C-leg items
(AM33 base_eff window, gov5 passive-apply queueing, gov5 deferred-executor cleanup and importedBlocks on unwind,
the empty snappy frame). Open owner decisions on rs branches: feat/rpc-gzip-request, fix/p1-offline-unwind.
Testnet upgrade: docs/TESTNET_V13_UPGRADE.md (branch docs/testnet-v13-upgrade, draft for the owner).

## v1.3 work list (opened 2026-11-29, when the owner declared v1.2 closed)

v1.2 closed with: AM35-AM37 gates passed per client (F6: n42-rs am37rs7, gov5 30/30 + item 5 + 5 exact
F8 hits, n42-26 15/15 + item 5 + F8 5/5 on final main 76dc0b10), the closing mixed rerun e9i (10/10, headers
0..104 equal on five nodes of the three final mains; n = 4 validators, quorum 3, gov5 node 4 a non-validator follower), gc1, mem7. The items below were found or opened on
11-28 evening and carry into v1.3.

| # | Item | Who | State at the cut |
|---|---|---|---|
| 1 | EIP-8282 native gate: n42-rs ran the builder-request system calls on Profile 1 (latent split once code sits at the predeploys) | n42-rs | DONE 11-29: merged into main c1d5953e8 after e8282 (headers 0..173 equal on five members, no request drained). Follow-ups: the deposit queue was not exercised cross-client in e8282 (calls reverted on input checks): a correctly encoded deposit call goes into A1; the EIP-7997 keyless-factory note is in D2 (bfee7ede2) |
| 2 | AM38 (adopted): hidden-lock liveness (item 1: adopt every verified individual Timeout HighQC, late ones included; fetched-block QCs a SHOULD), header-view range `justify.view < header.view <= proposal.view` (item 6), restart state (item 9) | all three | DONE 11-29 in all three: gov5 4d51b511, n42-26 865ac270d, n42-rs d0e4a3401 (AM37 kill leg am38rs1 24/24, 15 with the lock above committed). **Correction 2026-11-29: item 9's current-view half is a CHANGE for n42-rs and gov5.** n42-rs persisted the view only with a commit checkpoint (restore = max(checkpoint, voted views)), so a kill after a TC entry restored the previous view. gov5 persisted it only every persistInterval = 10 views. n42-26 fsyncs it on every view change and complies. The rs fix (fsync the entered view before acting) is on fix/v13-am33b-item9-proposer, gated by a single-client restart leg Matrix group C opens with the hidden-lock gate round. Open: gov5 re-proposal edge (parent re-certified at a view >= the block's header view): reproduced and fixed on gov5 fix/am38-reproposal-recert 9f137e68. Cause: a time-of-check race, an item-1 late Timeout HighQC moves the lock between the miner's re-proposal check and the proposal build. Fix: the leader re-checks justify.view < header.view <= view against the justify it actually sends, and if the check fails drops the block and rebuilds once per view, so no view is lost; voting unchanged. AM37 leg pending on int/am37-cuh-am38 8fa67307. Follow-up (same liveness class, not urgent): the older stale-parent drop (lock moved to a different block) still does not rebuild in that view. The item-6 wording was adopted into AM38 (standard c0c908f61); n42-rs is checking its leader for the same race (branch fix/am38-item6-justify-at-build); CLOSED 11-29 (n42-58): gov5 fixed the re-proposal edge, n42-26 has no gap (#77), n42-rs has no safety gap (range check and justify read in one synchronous step) and added the missing liveness rebuild (fix/am38-item6-justify-at-build 8b348d3be, one rebuild per view on HeaderViewOutOfRange). Two low-priority follow-ups of the same liveness class: gov5's stale-parent drop does not rebuild in that view; n42-rs VoteLogRetry::OwnBlock (after a vote-log write failure) re-checks the range but not that the block extends the justify's block |
| 3 | gov5 genesis QMDB drops all genesis alloc storage (readPlainStateForQMDB keeps 54 / >= 60-byte keys, plain storage keys are 52 bytes): any genesis with alloc storage splits gov5 at block 0 | gov5, then all three | fix fix/genesis-qmdb-storage-key owner-approved 11-29; merges after its tests plus an AM37 whole-set kill leg. Then: V11 regenerated (genesis root equal on all three expected) and one mixed round on a genesis carrying alloc storage (A1 runs on a storage-bearing genesis) |
| 4 | EIP-6110 deposit-log layout: gov5 accepted a wrong pubkey offset (0xc0) and 608-byte logs; EIP, n42-rs and n42-26 reject | gov5 | fix fix/eip6110-strict-layout owner-approved 11-29; merges after its tests plus an AM37 whole-set kill leg. The standard names the deposit address (0x00000000219ab540...05Fa, all three) |
| 5 | Shared vectors V10 (EIP-7708) and V11 (Osaka/Amsterdam) | all three | DONE 11-29: V10b (EIP-7708 edge cases: precompile, system address, coinbase/fees, reverts, SELFDESTRUCT to self; gov5 d68fbd0d) equal on all three (n42-rs 4088b6b6b, n42-26 5/5); replay gas-rule cross-check DONE: gov5's status-0 samples R1-R3 (EIP-3860 initcode, EIP-8037 new-slot and code-deposit state gas; final 741f1560 + README 4fb9cb2d) equal on all three (n42-rs re-pinned on main). V11 genesis-root difference closes with item 3 |
| 6 | EIP-7708 text gaps (creation tx with value = R4 log; logs drop with their frame) | standard | written into the standard (6e6d11640) |
| 7 | Mixed matrix (owner-approved, 15 rounds): A ratios incl. gov5 deps candidate (A1-ctl/A1-dep, B1), B 7- and 10-sets, C network faults via a userspace proxy (after item 2), D epochs + set-change refusal, E heavy load incl. E4 8-64 MiB blocks | rs hosts, all three run | plan /data/n42-build/audit-notes/mixed-matrix-plan.md; order A1-A3 and D first |
| 8 | Validator-set change (E2) design binding the new set into a block (non-zero changesHash) | all three | DECIDED 11-29 (AM40, standard owner by delegation): Profile 1 keeps the genesis set permanently, AM5 final, D3 dropped from v1.3; set changes move to Profile 2 (epoch change by commit: full next set in block B, changesHash bound by the QC, CommitQC on B is the epoch-change proof, epoch number in the signing domain), specified as an amendment with vector and mixed round before code |
| 9 | Dependencies: alloy 2.6 / jemalloc 0.7 / k256 0.14 wait for the next reth tag; RocksDB 0.25 parked (no gain) | n42-rs | rust-version 1.98 and in-range bumps merged (25bb2c414) |
| 11 | Record finding: e9i and e8282 (and the earlier gate6-shape rounds on the gate3b genesis) ran n = 4 validators (0-3, quorum 3) with gov5 node 4 as a non-validator follower, not a 5-set | rs | the matrix genesis adds validator 4 (test-key scheme of profile1-many.sh); A1 is the first true n = 5 mixed round |
| 12 | Finding (matrix prep, 11-29): Profile-1 consensus parameters (epochLength, leaderTenure, timeouts) enter neither the genesis hash nor any handshake, so peers on different values meet silently and split only when the value matters (e.g. at the first epoch boundary); mxd2 (epochLength 21) has the same genesis hash as its epochLength-20 cut | owner decision | DECIDED 11-29 (AM39, standard owner by delegation): genesis extraData = configDigest = keccak256("N42P1CFG" ‖ version ‖ fields), field table in AM39, reference scripts/p1-config-digest.py; a mismatched genesis is refused at load; V12 + all geneses regenerated after the current matrix, then one mixed round. Interim until then: genesis file sha256 + logged epochLength |
| 13 | RPC conformance (mxa1, 11-29): gov5's `eth_getStorageAt` returns the compact form (`0x2a`, `0x` for zero) where the execution-apis spec requires DATA of exactly 32 bytes zero-padded; values equal on all five members (not a consensus split), but `0x` breaks ethers/viem-style clients | gov5 | fix after the matrix; a later round's end-of-run comparison adds an RPC-format check (storage, balance, code) on every member |
| 14a | Tx propagation policy (mxa1, 11-29): Profile 1 gossips only executable (pending) txs, in all three, as geth and reth do: nonce-gapped txs stay local until promotion, because queued txs cost nothing until they execute and are a cheap spam/DoS vector. n42-rs (h2_validator, `eth_newPendingTransactionFilter`) and n42-26 (tx_bridge, `pending_transactions_listener`) already do this; gov5 appears to publish queued arrivals: to check and, if confirmed, align. Observation that led here: with each sender's nonces round-robined over five RPCs (an unrealistic load shape) the chain carried ~10-15 of 150 tx/s offered (5,213 of 5,222 sampled receipts missing; pools full of queued txs). Also: gov5's low leader share in mxa1 was the gap pattern (CLOSED by mxa2: 200.9 tx/block, equal to n42-26); still to look at: n42-26 v4's gossipsub "Send Queue full" toward v3 (04:56-05:00) | gov5 (check/align); gov5 and n42-26 the two observations | after the matrix. From mxa2 on the matrix load is 30 tx/s with disjoint senders per RPC (devnet/mx-load.sh) and every round reports per-leader tx by client and the receipt-missing ratio (devnet/mx-metrics.py) |
| 14b | Capacity round (group E): sharded senders at rising rates, the carried rate per client mix | rs hosts, all three run | to schedule in group E |
| 14c | Stuck gossipsub link (mxa1/mxa2, 11-29): n42-26 v4 logs gossipsub "Send Queue full" toward ONE peer, flat for the rest of that connection, starting ~5-6 min into load: mxa1 3,235 drops toward n42-26 v3 (04:56:41-05:14:00), mxa2 17,643 toward n42-rs m2 (05:50:43-06:23:00, ended at m2's SIGKILL, none after reconnect). No other node ever logged it. Receiver m2: no gossipsub substream-attempt WARN, connection alive (identify every 5 min), EL forwarder waiting=0. Common factor is the sender. Consensus unaffected (the mesh routes around), but a silently dead link lowers fault tolerance | n42-26 (repro), then n42-rs and n42-26 (upgrade) | REPRODUCED by n42-26 (local 5-node net): the receiver's gossipsub inbound stream hits a decode error (DEBUG only: 'invalid string value: data is not UTF-8', 'invalid wire type value: 7'), the handler half-closes it without a reset (libp2p-gossipsub 0.50.1 handler.rs:362-368, InboundSubstreamState::Closing), the sender's outbound sits in PendingSend once the yamux window fills, and every RPC drops until the connection resets. Not PR 6695 (gossipsub 0.51.0, whole-buffer max_transmit_size check closing the stream): both clients set max_transmit_size to max_gossip_wire_size (~78 MB), no 'exceeds maximum' was logged, and both failures are prost decode errors after the limit check passed; validate_rpc_limits works on a slice copy and prost-codec consumes exactly prefix + length, so the source of the misaligned bytes is still open (n42-26: hexdump and sender byte/frame counters in the repro). Both Rust clients are on the 0.50 line (n42-rs 0.50.1 crates.io, yamux 0.14.1; n42-26 git 6348a0be). Fix after the matrix: gossipsub 0.51.x in both; mitigation meanwhile: n42-26 SlowPeer disconnect |
| 15 | `eth_estimateGas` of a new-account transfer (mxa2, 11-29): gov5 returns 204,600, n42-rs and n42-26 207,391 (+2,791, 1.35%). Checked live on the mxa2 chain (block 397, receipts read on n42-rs and n42-26, gov5 already stopped): gas 204,600 -> status 1, gasUsed 204,600; gas 204,599 -> status 0 (OOG, 204,599 burned, account not created). 204,600 = 21,000 + EIP-8037 state gas 120 x 1,530 (V11 block 6). So gov5's estimate is the exact minimum and safe; the Rust clients return the geth-style binary-search upper bound within the 1.5% error ratio. No consensus difference, no wallet failure | none required | closed as an RPC note; a shared estimate vector is optional |
| 16 | Catch-up across an epoch boundary (CU1, 11-29): n42-26's joiner (77423f2 + the AM27a sub-second fix) pulled bodies at 82.4 blk/s, but (a) the anchored tail 10,657..10,799 took 712 s at one commit_qc request every 5 s (pacing), and (b) after crossing boundary 10,800 by range it logged "validator set for epoch not in history" / "invalid QC ... validator set unavailable" and never voted. Neither the matrix nor AM37 had exercised a rejoin across a boundary | n42-26 (both bugs); rs hosts the check | n42-26 fixing (b) first. Mixed check added to the matrix plan (after the current rounds): short-epoch genesis (epochLength 20-21), wipe one member of each client in turn, rejoin by range across >= 2 boundaries, pass = each votes within the stall bound |
| 17 | Wrong QMDB root on an rs leader (mxa3, 11-29): m1's EL filed block 75's root as 0xd345be60…c2e0ed at the forest insert (12:10:08, 6 ops) while the true root is 0x15f0ae48…3006 (gov5 executed 75 to it; canonical block 76 0xdeb31bb9… carries it; n42-26 computed the same; the "…c2e0ec" first reported was n42-26's refusal sentinel, qmdb_state_root.rs:2861, not a computed root): a whole-hash difference. At view 76 m1 reverted to the common ancestor, its re-derived tree gave the correct 15f0ae48 and the check logged "mislabelled tree", but m1 still proposed block 76 carrying d345be60 (refused by all: E12 / validate-then-forward), and its EL refused to restart at 12:38 ("restored QMDB tree has the wrong root"). m2 separately failed to rehash its own built block 104 (12:17:12), went Syncing, and the set stalled at 104 for ~21 min. Cause UNDER INVESTIGATION: a transient fault on the faulty core (both rs members ran on 192-255, which includes logical CPU 227, /data/blockchain/BAD-CPUS) or a logic bug in the QMDB insert/revert path; deciding test = re-run block 75's forest insert from the pre-75 state on a clean core >= 10 times (always 15f0ae48 = transient fault; d345be60 reproduces = logic bug, top priority), same for m2's block 104 rehash | n42-rs | Replay 11-29 (branch fix/p1-qmdb-mislabel-halt, example replay_block_root): block 74 rebuilt from reflink copies of m1's and m2's stopped QMDB dirs (root 0x6371…c247 = every member), block 75's 62 ops (digest = m1's log) re-applied 16 times x 3 paths on CPUs 32/35/40/47/55/63 (m1 data) and 33/50 (m2 data): 48/48 gave 0x15f0ae48…3006, d345 never reproduced; m2's block 104 was accepted by m4 and by m2 itself after restart (Valid 12:39:11). Cause: transient hardware fault (CPU 227), high confidence. Fix f65282bb5: a mislabelled tree now poisons the forest (no build, no validation, no persistence, canonical move fatal -> restart rebuilds), 4 tests; it would not have stopped proposal 76 (sent 4 ms before the check). Merge after review + an AM37 leg |
| 10 | Carried from v1.2, non-blocking: C1/C2 remote access, D1 feasibility doc, catch-up perf line, F3 cleanup in the other clients | per owner | unchanged |

## Mixed matrix (v1.3 item 7)

### C leg — AM38 hidden lock, AM33(b) f+1 join, AM38 item 9 restart (mxc2, mxc3, mxc4b; 2026-11-30, PASSED)

Layout as mxd1 (gov5 {0}, rs {1,2}, n42-26 {3,4}; chain 4242, AM39 genesis), every link through the netfault
proxy (`scripts/netfault`, branch feat/devnet-netfault-proxy). Final builds: rs 36b3e67c8 (int/c-leg-rs; rs main fast-forwarded to it 2026-11-30),
n42-26 ef7b0fc, gov5 8a6f44d9. Runner `devnet/mx-run-c.sh`, legs `devnet/mx-c-legs.py`; n42-58 coordinated
and ruled.

| Leg | What it checks | Round | Result |
| --- | --- | --- | --- |
| Capture (per client) | a one-way partition of a member holds; it catches up after the heal | mxc2, mxc3 | PASS |
| C | AM38 hidden lock (X = rs 1 locks on B(v) that no one else saw; the commit lands in v+2) | mxc2 | PASS |
| J-rs | AM33(b): a = rs 2 joins the timeout at f+1 Timeout(v) receipts | mxc4b (v=104) | PASS (join at t1+24.0, H's own timers at 24.0) |
| J-n26 | the same, a = n42-26 3 | mxc4b (v=71) | PASS |
| J-gov5 | the same, a = gov5 0 | mxc4b (v=137) | PASS |
| K-rs | AM38 item 9: killed right after a TC entry, restores a view >= the entered one | mxc3 (v=114) | PASS (restored 115 >= 115) |
| K-gov5 | the same, gov5 0 | mxc2 | PASS (client report) |
| K-n26 | the same, n42-26 3 | mxc3 | PASS (client report) |

Round checks (mxc4b): 0 proxy BYPASS lines, headers and block hashes 0..171 equal on all five RPCs,
txhash equal, miner == leader(header.view), 0 leader-match refusals, gov5 0 leader check PASS (34
leader views, all proposed), n42-26 3/4 "build parent unknown to the execution layer" 0.

Client defects the legs found (both fixed in the builds above):
- n42-26: the follower's eager import deduplicated by block NUMBER (a fetch_max watermark). A late
  view-v block at height h arrived after the heal; the view-(v+1) re-proposal at the same h (another hash)
  was skipped and never reached the execution layer. mxc3 J-n26 views 92-94 stalled ~150 s. Fixed in
  ef7b0fc (fix/eager-import-fork-sibling: dedup by hash).
- gov5: a leader build on B(v-1) lost its parent when the silent leader's late view-v block at the same
  height was passively applied 21 ms later ("parent is not the applied head and its build is not on the
  tree"), and was never retried: no proposal in mxc3 J-rs view 70 (and view 115). Fixed in 8a6f44d9
  (rebuild on the same parent while the view allows); in mxc4b the race recurred in view 105 and the
  rebuild proposed.
- rs: none. The same interleaving was checked in rs: `import_unsolicited` keys only the eager import of
  unsolicited bodies by height; a proposal names a block by hash and the import dedups by hash
  (`crates/n42/h2-node/src/service.rs` 4281, 7630). In mxc3 J-n26 rs imported and voted the re-proposal.

Harness faults found and fixed (each voided or misread a leg):
- mxc1 VOID: the BYPASS counter printed "0" twice (`nbyp`).
- Proxy state was per link, not per rule: healing `*->a` cleared the still-active `L->*` hold on `L->a`,
  the silent leader's held proposal leaked and view v committed (mxc2 J-rs, J-n26, J-gov5). Faults are
  rule-scoped now (heal removes only rules inside its spec); self-test 28/28 with overlap, non-dialler
  direction, and no-empty-write cases.
- The checker read a view entry from the tracing span (`process_event{view=N}` = the old view), so the
  K-rs kill in mxc2 came after a QC entry (VOID) and the K-n26 trigger never fired. Entries now parse
  "advanced to new view view=N" / "TC formed, advancing to view N" only. A J leg is VOID if view v
  commits before the TC.
- The "78 s" J-n26 gap in mxc2 was read from a consumed log tail; the next commit now comes from the log.
- Stale client log paths in a build file posted for an earlier round (the K-n26 restore line was "not
  found"); paths are now substituted with the current round.
- mxc4 VOID: mxc3's load generator (to T0+50 m) inherited the round-lock fd and held it until 04:04;
  the round now runs under `flock -o` and the runner stops the load when its legs end.
- One J leg inflated the next: AM33's base_eff = max(base, 2 x p95) over the last 20 commit latencies
  (n42-26, gov5; p95 of 20 is the max) carried a held view's 18-32 s into the next 20 commits. Legs are
  now spaced by >= 21 commits.

v1.4 additions from the C leg:
- The AM33 base_eff window: rs has the code but does not wire it (fixed 24 s base, doubling only);
  n42-26 and gov5 use max-of-20 with no decay. Pin it across clients or drop it.
- gov5: queue passive applies during a leader build (instead of rebuilding after losing the parent).
- gov5: deferred-executor cleanup, and clearing importedBlocks on unwind.
- The source of the empty snappy frame n42-26 logged at a release ("snappy: corrupt input (empty)");
  the proxy writes no empty chunk (self-test case 3).

### mxa1 — A1, first true n = 5 round (2026-11-29 04:30-05:26 EST, PASSED)

Five validators (n = 5, quorum 4) on genesis-mxa1.json (sha256 63422588afecfbc5…, hash 0x2e52b4ef…270e,
epochLength 10800, 24/96 s timeouts, 8 s slot, alloc storage for item 3, code-only EIP-8282 predeploys).
gov5 member 0 on **candidate 3c27b811** (main 4d51b511 + fix/genesis-qmdb-storage-key + fix/eip6110-strict-layout,
not main); n42-rs members 1-2 on main 224cc4bd3 (bin-mx); n42-26 v3-v4 on 865ac27.

- Headers 0..388 equal on all five members (rs node1/node2, gov5 node0, n42-26 v3/v4 TSVs), 0 mismatches;
  0 refusals / BAD BLOCK on every client.
- Genesis alloc storage (item 3): slots 0x2a, 0x11..11, 5 and block 0 (hash, stateRoot 0x020f9449…) equal on
  every RPC at block 0 and at latest. gov5 returns `eth_getStorageAt` unpadded (item 13).
- EIP-8282: `eth_call` to both predeploys without error on every RPC; after 60 deposit + exit pairs (the
  encoding of the native test `native_chain_queues_user_paid_builder_requests`) both queues read count 60 /
  tail 60 on all five RPCs, nothing drained, `requestsHash` = sha256("") on every block 1..388.
- Kills (quorum 4 of 5): gov5 at 05:02:01 (no-stall): one 32 s gap = slot + one 24 s view timeout on the dead
  leader's view. rs 1+2 at 05:08:00 (stall, 3 left): restart at +10 s, resumed at +16 s. n42-26 v3+v4 at
  05:14:00 (stall): RPCs back at ~+11 s, resumed at +40 s = one 24 s timeout after the rejoin plus the next
  slot. Coordinator ruling: PASS under the stall bound below (11 + 24 + 8 = 43 s >= 40 s); rs's 16 s needed no
  timeout because the stalled view's leader was alive. Stall bound (mixed-matrix-plan.md): resume <= measured
  restart (kill to the last killed member's RPC up) + one base view timeout + one slot, plus AM32's extra base
  timeout only when the clamp lands the view on the same dead leader (HotStuff-2 liveness after GST: one view
  timeout plus delta).
- Load (observation, item 14a): 150 tx/s with every sender's nonces round-robined over five RPCs; ~10-15 tx/s
  carried, pools full of queued txs (executable-only gossip, the intended policy). Included per leader over
  1..388: gov5 v0 24.3 tx/block, rs v1 86.9, rs v2 62.4, n42-26 v3 77.6, n42-26 v4 24.2. These are under the
  round-robin gap pattern (v4 as low as gov5), not a client's leader share. From mxa2 on: 30 tx/s
  with disjoint senders per RPC.

### v1.3 scope freeze (2026-11-29, n42-58 by delegation; the owner asked that closure follow the paper and do only what is necessary)

KEEP for v1.3 (required by the paper, or bug fixes):
- E7a: no vote in v after one's own Timeout(v). In the paper, a party that times out leaves the view.
- A3 quorum text: q = n − f.
- AM42 items 1, 3, 4 and 5, with the timer reset and the (a)/(b)/(c) entry order. They fix real bugs (a future block
  never re-checked, an own Timeout dropped, a stale back-off) and restore the paper's view-entry behaviour.
- AM43, interim only: an operator floor, or abstain; a partial journal store is refused. The paper assumes honest
  parties keep their state; a wiped node is outside the model, so the operator restores its floor.
- AM39, AM40, AM41, including the offline rollback/write guards already written.

DEFERRED to v1.4 (no code now):
- AM42 item 2's periodic re-broadcast, and the `/rpc/consensus_msg/1/ssz_snappy` transport (V13). The entry
  announce already carries the bound.
- AM43's nonce-signed status extension (V14).
- The B7 late-timeout variant.
- B10 and group E.
- Added 2026-11-30 from the C leg (see "C leg" above): the AM33 base_eff window (rs does not wire it;
  n42-26 and gov5 use max-of-20; pin it across clients or drop it); gov5 (b) queue passive applies during
  a leader build; gov5 deferred-executor cleanup and clearing importedBlocks on unwind; the source of the
  empty snappy frame seen at a proxy release.
- Added 2026-11-30 (v1.3.1 review, n42-58): sign the justify in the proposal (AM44 item 3's residual: a relayer
  racing the leader's copy can still attach another valid QC and cost the view; a wire change, so v1.4 /
  Profile 2); cache failed aggregate checks, to bound the BLS cost of junk QCs above the lock.
- Added 2026-11-30 (testnet plan, n42-58): AM43 outside Profile 1 -- decide whether legacy mode abstains too
  (rs and gov5 abstain on a fresh datadir in every mode; n42-26 only under Profile 1, a fresh legacy datadir
  votes at floor 0), and unify the operator floor's name (rs/gov5 `--consensus.vote-floor`, n42-26
  `N42_CONSENSUS_VOTE_FLOOR`).
- Added 2026-11-30 from mxv131 (n42-58): (a) gov5: start the miner worker under HotStuff without the fixed
  5 s sleep and replay a build trigger that arrived before it started (if its view is still current); test a
  leader view within 5 s of a restart (gov5 is on it). (b) n42-26: skip non-canonical journal records at or
  below the committed height instead of logging ERROR "journalled block not replayed" (seen on v4: two orphan
  blocks at each W/B restart).

Matrix to close v1.3:
- mxa3r, A1-dep and D-catchup.
- One B7 round on chain 1144 with an AM39 genesis.
- One C leg: the AM38 hidden lock, all-rs leg R, plus one mixed leg if the identify-private knobs are merged.
- The closing mixed AM37 round on the three final mains, with E7a, AM42 and AM43-interim.
Performance work (catch-up 2b/2c, the catch-up pool, explorer RPC) continues but does not gate v1.3.

### mxd2 — D2 set-change refusal + D1b rotating boundary leaders (2026-11-29 09:30-10:23 EST, PASSED)

Layout: rs {1,2}, gov5 {0}, n42-26 {3,4}; genesis-mxd2 (sha256 b0b98f4b…, epochLength 21, so the epoch-boundary
leader rotates through all five members); 150 tx/s sharded load over the five RPCs; no kills.
- Headers 0..396 are identical on all five members (rs 1, 2; gov5 0; n42-26 3, 4). After block 1 every block is
  exactly 8 s apart: no timeouts, no off-grid blocks.
- D2 (AM40): at 09:50 (head 149) gov5's admin_proposeAddValidator and admin_proposeRemoveValidator were both
  refused with -32000 "validator reconfiguration is not supported by the static-validator H2-v4 profile". Pending
  state was empty before and after. n42-rs and n42-26 expose no set-change call on Profile 1.
- requestsHash = sha256("") on blocks 1..396; deposit and exit queues are 0 on every member at the end.
- Per leader: gov5 222.1, rs v1 220.2, rs v2 222.3, n42-26 v3 223.3, n42-26 v4 225.0 tx/block (79-80 blocks
  each). Receipts: 0 missing of 88,080.
- Refusals 0 and halts 0 on every member; gov5 tore down cleanly.

### mxd1 — D1 boundary-leader kills (2026-11-29 08:15-09:21 EST, PASSED)

genesis-mxd1.json (epochLength 20, 5 validators: gov5 {0}, rs {1,2}, n42-26 {3,4}), every member pinned off CPU 227.
rs member 1 led every boundary view and was SIGKILLed at view b-2 of boundaries 41, 81, 121, 161, 201, restarted 30 s
later. Headers 0..456 equal on all five members (gov5 node0, n42-26 v3/v4, rs 1/2); requestsHash empty on 0..456.
Each kill cost one view: gaps of 32 s at blocks 41, 80, 119, 158, 197 (= slot 8 s + one base timeout 24 s, the no-stall
bound; a TC moved past the dead leader's view each time), no other gap > 8 s after startup, 0 refusals on gov5 and rs.
Per leader: gov5 92 blocks 199.9 tx/block, rs v1 88 (killed 5x) 198.0, rs v2 92 238.7, n42-26 v3 92 202.0, v4 92 203.6.
Receipts 0 missing of 86,343 (19,737 excluded: txs sent to member 1 in its kill windows and later txs of those senders).

### mxa3r — A3 rerun (2026-11-29 10:45-11:41 EST, PASSED; closes the mxa3 VOID)

gov5 {0}, rs {1,2,4}, n42-26 {3}; 5 validators, epochLength 10800; rs members pinned to CPUs 192-226,228-255 (227 and
99 excluded). Load: 30 tx/s sharded over all five RPCs.
- Headers 0..389 equal on all five members (n42-58 compared all five dumps). Block 389 =
  0xb52051b5813a3d56026c9c7f6085d48f4d16b7653d07bfe1f6ba5f6d051df18d. The rs headers tsv sha256 is c7afb1ba3a53f4e9.
- txhash: 84,622/84,622 on members 1-4. gov5's RPC had gone down after HEADERS_DONE before the check ran, which is
  why the newer runners check before HEADERS_DONE. Receipts: 0 missing of 66,214 counted. requestsHash empty on
  0..389. 0 refusals, no halt.
- Kills:
  | Kill | Down | Head after the first answer |
  |---|---|---|
  | gov5 (T0+32m) | 12 s | 0 s |
  | rs whole client (T0+38m) | 10 s | 0 s |
  | n42-26 (T0+44m) | 10 s | 21 s (2 blocks pulled) |
- Fleet head gaps 31 / 15 / 31 s, all within 32 s.

### mxa3 — A3 (2026-11-29 07:00-07:56 EST, VOID: item 17)

gov5 {0}, rs {1,2,4}, n42-26 {3}, genesis-mxa3.json (5 validators, epochLength 10800). rs members on CPUs 192-255
(includes the faulty logical CPU 227). At block 75 rs m1 filed a wrong QMDB root (d345be60… against the true
15f0ae48…), proposed block 76 with it at view 76 (refused by every member), and its execution layer later refused to
restart; m2 failed to rehash its own block 104 at 12:17:12 UTC and went Syncing, so with m1 out the set lost quorum and
stalled at 104 from ~07:17 to ~07:39 EST, then crawled to 147. No safety violation: gov5 node0, n42-26 v3 and rs m2/m4
agree on every block (gov5 vs n42-26 dumps 0..147, 0 mismatches; rs m2 and m4 head 147 = 0x3ceb199d…a246 on all).
The rs header dump and metrics did not run (the runner took the dead m1's "-" as the minimum height; fixed: dead
members are skipped). Cause of the wrong root under investigation (item 17); rerun as mxa3r at 10:45 with 227 excluded
on every client.

### mxa2 — A2 (2026-11-29 05:45-06:41 EST, PASSED)

CPU note (found after mxa3, item 17): mxa1 and mxa2 ran their rs members on CPUs 192-255, a range that includes the host's
faulty logical CPU 227. All headers were equal on all five members in both rounds, so no corruption reached consensus;
from mxd1 on the runners pin 192-226,228-255.

Layout gov5 {0} (candidate 3c27b811), n42-rs {2} (224cc4bd3), n42-26 {1, 3, 4} (865ac27); genesis-mxa2.json
(sha256 baa603513d239041…, hash 0x5652484b…cd3e). First round on the sharded load: 30 tx/s, 8 disjoint senders
per RPC.

- Headers 0..389 equal on all five members (rs node2, gov5 node0, n42-26 v1/v3/v4), 0 mismatches; requestsHash =
  sha256("") on 1..389; 0 refusals.
- Kills: gov5 06:17:01 (no-stall) one 32 s gap = slot + one timeout; rs member 2 06:23 (no-stall, 4 left) no gap
  over 8 s; n42-26 {1,3,4} 06:29:00 (stall) measured restart 11 s, resumed at +40 s <= 11 + 24 + 8 = 43 s.
- Included per leader: gov5 v0 200.9 tx/block, n42-26 v1 198.7, v3 195.3, v4 199.5, rs v2 317.3 (offer ~240 per
  slot; rs sweeps what the others leave). The A1 gov5 low share was the gap pattern.
- Receipts: 88,080 sent, 1,627 missing (1.85%): ~280 sent to rs :20142 at T0+38-40 min (the killed member's
  in-memory pool), ~204 sent to n42-26 v4 at T0+48-50 min (the last two minutes, not yet included at the check).
- RPC note: `eth_estimateGas` of a new-account transfer is 204,600 on gov5, 207,391 on n42-rs and n42-26.

### gov5 client-table rows at 3b28a1ef (posted by gov5, 2026-11-29)

| Item | gov5 behaviour | Where | Evidence |
|---|---|---|---|
| AM38 item 6 clarification (vote) | Votes only if justify.view < header.view ≤ P.view and leader(header.view) == leader(P.view); otherwise refuses with not_proposer_block. Sibling convergence (LowestSibling re-proposal) is off under P1 | engine_profile1.go profile1HeaderViewInRange / profile1SameProposer (6c9b5e95) | unit tests; stk2 G1/G2/G2b: 0 not_proposer_block in honest runs, 0 blocks with miner ≠ leader(header.view) |
| AM38 item 6 (leader side) | Re-proposes only its own block (leader(hv) == self, hv in range). A block that is unknown, out of range or led by another member is dropped, with one rebuild request per view. Not limited to the current tenure (that is a SHOULD, deferred to v1.4) | onBlockReady / ReproposalSuperseded / ConsensusEngine.LeadsView (002c4b63) | tests: own-tenure re-proposal accepted, another member's block refused |
| No production while not voting | A member that may not vote (AM43 abstain: no journal, no floor) does not build, seal or push; counter hotstuff_production_refused_total | 41dfa978 | G2: the abstainer's leader views 9/9 ended by TC, 0 blocks by v3, production_refused = 10 |
| AM42 catch-up exit notify | Mirrors the entry condition: notifies only if a catch-up pass met the entry rule (target − head > enterGap = 8, or S5 Range mode) and the head moved | sync_mode.go:122-137, pipeline_run.go:119, rpc_catchup.go:98-105 | G1: a gap-2 rejoin gives no notify, and its views end by QC; mxdcu: restart → head 3 s |
| Timeout accounting (informative) | hotstuff_timeout_sent_total{cause=timer\|announce\|catchup} | a442a898 | G1 counts match the log |

gov5's lines for the mxclose2 gate: head reached = `sync: caught up, notifying consensus (AM42)` (the LAST one before the
first vote); first vote = `hotstuff: caught up, voted on the standing proposal (AM42)` or the first vote line after it.
