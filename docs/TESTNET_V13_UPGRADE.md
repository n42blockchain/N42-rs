# Testnet upgrade to the v1.3 builds: options for the owner

Status: DRAFT for the owner's decision, 2026-11-30. Nothing here has been run on the testnet.
Scope: moving the N42 testnet to the v1.3 builds of the three clients, now that v1.3 of the mixed
production standard, profile 1 ("P1", `docs/MIXED_PRODUCTION_STANDARD.md`) has closed.

Builds cited (every file:line below is at these commits unless stated otherwise):

| Client | v1.3 build | Notes |
|---|---|---|
| n42-rs (this repo) | main `36b3e67c8` | `40073678b` (this branch's base) changes only scripts and docs after it |
| gov5 | main `8a6f44d9` | paths relative to the gov5 checkout |
| n42-26 | `ef7b0fc` (named by n42-26; branch `fix/eager-import-fork-sibling`, not yet merged) | descends from origin/main `ef75be4`; between them only consensus-service files differ, so the startup/chainspec lines below hold for both. The local `main` checkout (`9b75e13`) is 97 commits older and has no AM39-AM43 code; do not deploy it. The final n42-26 build is still TBD. |

## 0. Assumption: which genesis the testnet runs

The path of the live testnet genesis is still with the owner. This plan does not know it and
assumes it is one of the following pre-P1 geneses (none of them carries `n42Profile` or an AM39
digest):

| Candidate | Chain id | Consensus | Where |
|---|---|---|---|
| gov5 `mainnet_qmdb_staggered` (the 7-node HotStuff fleet) | 94 | hotstuff, legacy signing (no `interopV4`), `eofTime` active, `shanghaiBlock` / `cancunBlock` as block numbers | gov5 `params/chainspecs/mainnet_qmdb_staggered.json`; rs copy `crates/chainspec/res/genesis/gov5/mainnet_qmdb_staggered.json` |
| gov5 `qs_epoch_test` | 95 | hotstuff | gov5 `params/chainspecs/qs_epoch_test.json`; rs copy `crates/chainspec/res/genesis/gov5/qs_epoch_test.json` |
| gov5 embedded `--chain testnet` | 1142 | apos | gov5 `params/chainspecs/testnet.json:2` (chainId), `:19` (`"consensus": "apos"`) |
| gov5 `hotstuff_testnet` / rs `n42_devnet.json` | 1143 | hotstuff | gov5 `params/chainspecs/hotstuff_testnet.json`; rs `crates/chainspec/res/genesis/n42_devnet.json` |
| n42-26 `scripts/testnet.sh` | 4242 | hotstuff (native) | n42-26 `scripts/testnet.sh:48`, `:472-562`; built-in dev spec `crates/n42-chainspec/src/lib.rs:291,320` |

The explorer doc (`docs/EXPLORER_RPC_PERF.md` section 1) reads its setup from n42-26's
`docker/blockscout.env`, which says `CHAIN_ID=4242` (`:10`). That hints at the 4242 shape, but it
proves nothing about the live node. If the testnet is chain 94, section 1.4 adds blockers that the
other candidates do not have.

**Owner input needed (O-1):** the live genesis file (sha256), its chain id, and which client
binaries run each member today.

---

## 1. What a v1.3 build does on an OLD genesis (no `n42Profile`, no AM39 digest)

Short answer for all three clients: **no client refuses an old genesis. Each runs its pre-P1
("legacy") mode.** Every P1 check in all three clients is guarded by "the genesis declares
`n42Profile`". There is no switch that turns P1 on at a later block or time (section 1.5). The
exceptions are a few consensus-safety rules that are not tied to P1 (AM43 abstention in rs and
gov5, E7a in all three, the AM35 journal). Section 1.6 has the table, and section 4 the operator
rule that comes from it.

### 1.1 n42-rs (main 36b3e67c8)

- **Parse / init / start: runs, no refusal.**
  - `profile1()` returns `Ok(None)` when the key is missing ("a pre-profile chain, read as before"):
    `crates/n42/qmdb-reth/src/profile1.rs:337-340`. The module states the scope at `:27`: "A genesis
    without `n42Profile` is untouched by all of this (AM9)".
  - AM39 is checked at three points, and each one returns early when the profile is not declared:
    - the strict check of `init`/`init-state`/`node` returns at
      `crates/n42/qmdb-reth/src/profile1_digest.rs:581-585`, called from `bin/n42/src/main.rs:199-212`;
    - the stored header-0 check: `profile1_digest.rs:603-611`, called only `if is_profile1`
      (`bin/n42/src/main.rs:453-465`);
    - the raw-text key rules run only when the raw file declares the profile:
      `crates/n42/qmdb-reth/src/chainspec.rs:66-72,110-111`.
  - An old genesis whose `extraData` is a Clique-style vanity/seal is never compared with a digest.
  - A unit test loads every shipped pre-P1 genesis (including gov5 94/95) and asserts all of the
    following: `profile1 == None`, today's vote rules, and no override refusal
    (`profile1.rs:891-925`, `shipped_pre_profile_geneses_are_untouched`).
- **P1 features that are OFF on an old genesis:**
  - AM10 forbidden env/flags: `refuse_overrides` returns Ok (`profile1.rs:734-741`; called at
    `bin/n42/src/main.rs:186` and `crates/n42/h2-node/examples/h2_validator.rs:317`).
  - Header profile: `header_rules()` returns the default, "today's behaviour, nothing more checked"
    (`profile1.rs:607-620`).
  - Fixed gas limit and `maxBlockBytes`: `None` (`profile1.rs:624-640`).
  - AM36 validate-before-forward gossip (`h2_validator.rs:440-446`).
  - P1 vote rules, AM35 commit-after-own-import and the block journal (`h2_validator.rs:727-735`,
    `:935-939`).
  - AM40 fixed set (`h2_validator.rs:640-643`).
  - AM41 `debug_setHead` refusal (`bin/n42/src/main.rs:866-879`).
  - P1 memory defaults: they apply only when `--chain` names a P1 genesis file
    (`crates/n42/qmdb-reth/src/profile1_memory.rs:101-103,244-254`). This includes the QMDB
    entry-file layout knob (`:175-181`), so a legacy datadir is not moved to file mode.
  - Legacy activation fields such as `deferredExecutionTime`, `mobileAnchorTime`, `twoPhaseVoteGate`
    and `rotateOnTimeoutView` keep their genesis meaning. P1 forces them only in
    `HotStuffGenesisConfig` under the profile (`crates/n42/qmdb-reth/src/hotstuff.rs:386-398`).
- **Still ON on an old genesis (not P1-gated):**
  - AM43 abstention: `floor_start()` (`crates/n42/h2-node/src/persistence.rs:249-268`) is called
    whenever a datadir store exists (`h2_validator.rs:572`). A fresh datadir with no
    `--consensus.vote-floor` gives `Abstain` (`persistence.rs:259`), persisted as `NoFloor` (`:258`).
    A journal without a floor file gives `None`, which means a normal start (`:260`).
  - E7a: `record_timeout` (`crates/n42/h2-consensus/src/protocol/round.rs:165-174`) is called when
    signing its own Timeout (`protocol/timeout.rs:374`), with no profile check.
  - A partial journal refuses the start (AM43 rule 5, `persistence.rs`, `StoreError::PartialJournal`).
  - AM41 fault injection: compiled only with the `test-hooks` feature
    (`crates/n42/h2-node/src/lib.rs:33-34`). Even then it runs only on chain ids 1143, 1337, 4242
    and 31337 (`crates/n42/h2-node/src/test_equivocate.rs:41`). A release build has no injector on
    any chain.
- **Signing on a legacy hotstuff genesis:** H2-v4 is used only when `interopV4` is set or the
  profile is P1 (`hotstuff.rs:394`). Otherwise the legacy gov5 signing is used
  (`h2_validator.rs:629-632`). Chain 94 has no `interopV4`, so rs signs the legacy way there, as
  gov5 does.
- **Existing datadir:**
  - Consensus journal: `vote-log.bin` and `consensus-checkpoint.json` have existed since
    `d9b9252ba` (2026-08-26). The legacy 20-byte vote record is still read (`persistence.rs:78,512`).
    A datadir from v1.0-v1.2 therefore loads as "journal present, no floor file", so it starts
    normally without a floor.
  - QMDB: a version-1 (heap) checkpoint migrates once to the entry file
    (`crates/n42/qmdb-reth/src/node_state.rs:3038-3054`) and "stays in file mode afterwards". This
    is a rollback hazard for P1 datadirs only, because legacy chains do not get the knob.
  - reth MDBX/RocksDB: the reth tag is unchanged since v2.8.1 (2026-10-23), so no reth schema step
    is expected. **Unverified.** Test that settles it: start the v1.3 `n42` plus `h2_validator` on a
    reflink copy of a v1.2 testnet member's datadir, follow 100 blocks, then run
    `scripts/fleet7.sh roll <i>` with `--kill`.

### 1.2 gov5 (main 8a6f44d9)

- **Parse / init / start: runs, no refusal.**
  - P1 comes only from the genesis: `IsProfile1` is `N42Profile == 1` (`params/profile1.go:26-30`).
    The field comment says 0 or absent means a legacy chain whose behaviour is unchanged
    (`params/config.go:198-203`).
  - `--profile n42` (`cmd/n42/cmd.go:701-702`) selects the execution family (n42 or eth), not P1.
  - AM39 and the P1 field checks run when parsing only if the config declares the profile
    (`conf/genesis_config.go:115-145`; `:128` also triggers on the string "n42profile" anywhere in
    the file).
  - `init` calls `CheckProfile1ConfigDigest` (`cmd/n42/initcmd.go:163`), which returns nil on a
    non-P1 chain (`conf/genesis_config.go:308`). On non-P1, the HIVE_* overrides are still applied
    (`initcmd.go:112-127`).
  - Node start: the validation, header-0 digest, forbidden overrides and limits all sit inside
    `if N42Profile != 0` (`internal/node/node.go:772-783`; `internal/node/profile1_startup.go:78`).
  - The P1 genesis header stamping is P1-only (`internal/genesis_block.go:307`).
- **OFF on an old genesis:**
  - AM40: `SetFixedSet` is called only on P1 (`internal/consensus/hotstuff/adapter.go:246-249`).
    Reconfiguration is otherwise allowed (`reconfig.go:97-98`). The admin RPC refuses only under
    H2-v4 (`internal/api/hotstuff_reconfig_api.go:43,73`).
  - AM41 runtime gates: injector env vars and `debug_setHead` are refused only on P1 or chain 1144.
    Elsewhere they are logged (`internal/testhooks/hooks_off.go:23-35,61-65`;
    `internal/api/api_misc.go:206-218`). The offline rollback/write guards refuse only when
    `IsProfile1` (`internal/offlineguard/guard.go:122-141`).
  - AM10: P1-only (`node.go:780`; `profile1_startup.go:38-56`).
  - P1 timeouts, header and clock checks: `adapter.go:255`;
    `internal/consensus/hotstuff/header_profile.go:136,430`.
  - Gas and size caps: `internal/node/profile1_limits.go:24`, `internal/miner/gas_limit.go:112`,
    `internal/miner/block_size.go:90`.
  - Per-view entry journal and commit-waits-for-durable-write: `engine.go:503`; `service.go:2485-2486`.
  - Legacy activation fields keep their configured time/block (`params/config_rules.go:396,448-512`;
    rotate-on-timeout `internal/consensus/hotstuff/validator.go:201-206`). The two-phase gate is
    `TwoPhaseVoteGate || P1` (`adapter.go:282`).
- **Still ON (not P1-gated):**
  - AM43 abstention: no persisted ConsensusState means "no journal"
    (`internal/consensus/hotstuff/service.go:1834-1839`). Without `--consensus.vote-floor`
    (`cmd/n42/cmd.go:150`) the node abstains (`service.go:2667-2669`;
    `internal/consensus/hotstuff/vote_floor.go:22-31`). This runs for every HotStuff chain
    (`service.go:786-799`).
  - AM35 vote journal: installed on every chain (`service.go:795-799`; vote store `node.go:2022`).
  - E7a: `engine.go:449-460` (timed-out case at `:453`).
  - AM42 catch-up notify: `internal/sync/caught_up.go:28-44`, `internal/consensus/hotstuff/timeout.go:764`.
    Some caller elsewhere could still gate it: unverified.
- **Existing datadir:**
  - Network manifest: compared if present, inferred and written if absent; an unknown version is
    refused (`internal/node/network_manifest.go:32-87,130`).
  - ConsensusState: v2-magic records decode as v2, anything else as v1, with no migration step
    (`internal/consensus/hotstuff/persistence.go` ~265-281).
  - The QMDB/MDBX schema version check is unverified. Only the portable snapshot has one
    (`lib/qmdb/portable.go:164`).

### 1.3 n42-26 (ef7b0fc)

- **Parse / init / start: runs, no refusal.**
  - Only a raw config with `n42Profile` (matched case-insensitively) goes to the P1 reader. Anything
    else goes to the plain `EthereumChainSpecParser` (`bin/n42-node/src/chainspec_parser.rs:36-46`;
    `crates/n42-chainspec/src/profile1/mod.rs:69-80`).
  - The profile is installed as `None` (`profile1/mod.rs:84-91`; `bin/n42-node/src/main.rs:1792-1807`).
  - AM39 runs only when the profile is declared: CLI pre-dispatch `main.rs:1752-1757`, called at
    `:1998-2010`; `install_genesis_profile` `:1797-1798`; stored header 0 `:3021-3031`.
  - An old genesis with non-empty `extraData` is parsed by reth as it is; only the genesis hash is
    compared (`main.rs:1760-1762`).
  - Init on a chain-4242 genesis without `n42Profile` is not refused.
- **Mode:** a genesis counts as "native" (N42 HotStuff/APoS) because of its config keys, not its
  chain id: `consensus` = hotstuff/apos, a `hotstuff` or `apos` section, or `n42Profile`
  (`crates/n42-chainspec/src/native.rs:47-58`). Chain ids 4242 and 94 appear only in the tests
  (`:67-71`). This corrects n42-26's own note, which reads `native.rs:47` as "chainId 4242 + hotstuff/apos, or 94".
  A genesis without those keys runs as plain Ethereum.
- **Validators on a non-P1 chain** come from `N42_CONSENSUS_CONFIG` or the `N42_VALIDATOR_COUNT` dev
  set, not from the genesis (`main.rs:2071-2102`). The header profile comes from env
  (`N42_GOV5_HEADER_PROFILE`, `N42_INTEROP_GENESIS_HASH`, `N42_GOV5_H2_PARTICIPANT`;
  `main.rs:2217-2235`). On P1 it is forced to Gov5H2.
- **OFF on an old genesis:**
  - AM43 abstention: it applies only when `profile1_node && !observer && validators>1`
    (`main.rs:4376-4379`; `persistence.rs:588-606`, rule at `:602`). A fresh legacy datadir
    therefore votes at once with floor 0.
  - AM42: `orchestrator/rejoin.rs:34-37`.
  - P1 vote rules: `n42-consensus/src/vote_rules.rs:35-57`.
  - AM40 fixed set: `main.rs:1435-1436`.
  - AM10 env refusal: `main.rs:1797-1800`, list at `profile1/mod.rs:169-214`.
  - `maxBlockBytes` cap: `main.rs:3869-3871`.
  - The memory defaults' gating was not checked.
- **Still ON (any chain):**
  - E7a: `main.rs:4337,4370`; `proposal.rs:171`; `round.rs:138`.
  - Operator floor env `N42_CONSENSUS_VOTE_FLOOR` (`persistence.rs:551-567`, read at `main.rs:2620`).
    n42-26 has no `--consensus.vote-floor` flag.
  - A partial journal refuses the start (`main.rs:2612-2619`).
  - AM35 block journal on by default. `N42_BLOCK_JOURNAL=0` turns it off with a warning on non-P1
    and is refused on P1. A non-durable `--db.sync-mode` is refused on every chain
    (`main.rs:269-296`).
  - Bench-only state-root skips need `N42_ALLOW_BENCH_MODE=1` and chain ids 4242400-4242499
    (`main.rs:2047-2058`; `n42-node/src/lib.rs:87-122`).
  - AM41 hooks need the `test-hooks` feature (`bin/n42-node/Cargo.toml:115-116`). The chain-1144
    refusal applies on every chain (`n42-network/src/test_hooks.rs:13,66-68`).
  - A rewind/offline-rollback guard was not found (grep): unverified, probably absent.
  - n42-26's posted claim that "the eager-import hash guard and build-parent re-import apply in
    every mode" was not traced: unverified.
- **Existing datadir:**
  - `vote_log.bin` from older builds (8/16/24 bytes) is migrated in place by zero-extending; any other
    length is refused (`persistence.rs:705-726`).
  - Block journal: framed "N42J" plus a version (`block_journal.rs:22,47,258`).
  - The reth schema is reth's own. A QMDB format check was not found: unverified.

### 1.4 Does a mixed v1.3 fleet stay consensus-compatible on an OLD genesis?

**Not established, and not tested in v1.3.** Every v1.3 matrix round (mxa1-3r, mxd1-2, C leg,
closing AM37) ran on P1 geneses. What the code shows:

- **Signing domain.**
  - gov5 uses H2-v4 only if `InteropV4 || P1` (`internal/node/node.go:2010-2020`); otherwise legacy
    `SigningMessage(view, hash)` (`internal/consensus/hotstuff/interop_v4.go:91-101`).
  - rs follows the same split (section 1.1).
  - n42-26 picks H2-v4 or not from env (`N42_GOV5_H2_PARTICIPANT`), not from the genesis.
  - So all three agree only if the operator sets each one up the same way.
- **Topics / handshake.**
  - gov5's consensus topic and status handshake are keyed by the genesis-hash fork digest on both
    paths (`node.go:2004-2006`; `internal/sync/rpc_status.go:98-103,293-305`).
  - n42-26 on non-P1 joins its native `/n42/*/1` topics, not the G2 topics
    (`n42-network/src/service.rs:1713-1740`), unless it runs in gov5-participant mode.
  - A default-configured n42-26 member does not mesh with gov5/rs on a legacy chain.
- **Validator set.** rs and gov5 read it from the genesis. n42-26 reads it from env on non-P1. A
  mismatch is caught only when signatures fail.
- **Chain 94 in particular.**
  - EOF is active (`eofTime` 1765238400, 2025-12-09) and neither Rust client implements it
    (`docs/N42_26_PORT.md`, "Still blocking" item 5; standard decision O10). Any EOF contract on
    chain 94 diverges.
  - Its `shanghaiBlock` / `cancunBlock` are block numbers that reth cannot use. The genesis has to
    be regenerated with `--fork-time` (`crates/chainspec/res/genesis/gov5/README.md`).
  - The standard lists exactly these as "chain-94/95 exceptions" that P1 deletes (P5).
- **Settling test:** a 30-min mixed round on a local copy of the live genesis
  (`scripts/gov5-local-genesis.py` for 94/95), with each client in the mode the operator would
  deploy and one member of each client. Pass criteria are the matrix's: equal headers, 0 refusals,
  and every client leads.

### 1.5 Activating P1 at a future height or time

**No client supports it.**
- gov5 has no `n42ProfileTime` or equivalent (P1 applies "from block 0", `params/config.go:198-202`),
  and it refuses built-in specs that declare `n42Profile` (`params/profile1_digest.go:769-770`).
- n42-26 has none either (`crates/n42-chainspec/src/profile1/mod.rs:3-4`).
- rs: `profile1()` reads a single key with no activation (`profile1.rs:337-345`), and the standard
  forbids activation fields (P2).

Scope of a fork-time activation, if it were wanted, is new code in all three clients:
- the switch from legacy signing to H2-v4 chain-bound domains at a view;
- the header profile and seal change;
- deferred execution k=1;
- fixed gas limit and `maxBlockBytes`;
- committee-pool and timeout changes;
- the closed key list (it would now have to admit legacy fields before the fork);
- a replacement for AM39, because the genesis hash cannot bind a later fork's config;
- new vectors (V1, V5, V6, V8, V12 variants at the boundary) and at least one mixed round across
  the boundary.

Rough estimate: 2-4 weeks per client plus a standard amendment, against the standard's premise
("All restart from one new genesis... no compatibility debt", standard section 0, P2, P5). Not
recommended.

### 1.6 Legacy-mode rule table (v1.3 binaries on an old hotstuff genesis)

Coordinator's ruling (2026-11-30), as written: *The standard's scope is Profile 1. Legacy-mode
differences are not violations, and v1.3 has no code change for them.*

| Rule | n42-rs | gov5 | n42-26 |
|---|---|---|---|
| Refuses the old genesis | no | no | no |
| AM39 digest check | off | off | off |
| AM10 forbidden env/flags | off | off | off |
| AM40 fixed validator set | off | off (reconfig allowed; RPC refuses only under H2-v4) | off (set from env) |
| AM41 rewind / offline guards | off | off (except chain 1144) | not found |
| AM41 injectors | compiled out (release) | refused or logged | compiled out (release) |
| AM36 validate-before-forward, P1 vote rules, P1 header rules | off | off | off |
| AM42 entry announce | P1 vote rules only (unverified for legacy) | on (catch-up notify) | off |
| AM35 vote journal | on | on | on |
| AM35 block journal / commit-after-durable | off | off | on by default |
| **E7a** (no vote after own Timeout) | **on** | **on** | **on** |
| **AM43: fresh datadir, no floor given** | **abstains** (Timeouts only) | **abstains** | **votes at floor 0** |
| AM43 operator floor | `--consensus.vote-floor <v>` | `--consensus.vote-floor <v>` | `N42_CONSENSUS_VOTE_FLOOR=<v>` |
| AM43 partial journal refused | yes | unverified | yes |
| P1 memory defaults | off | n/a | unverified |

---

## 2. Options

Every option has the same first step: **freeze the inputs.**
- Record the live genesis (sha256), each member's binary and commit, and the head (number, hash,
  state root).
- Take a reflink or copy backup of every member's datadir, including the consensus journal
  directory.

### (a) Regenesis on an AM39 Profile-1 genesis

A new chain: chain id 1144 (the standard's, section 5; 94, 95, 1142 and 1143 are retired),
`n42Profile: 1`, the closed key list, every fork at 0, and `extraData` = configDigest.

Two variants:

- **(a1) Fresh state.** The alloc holds only the Prague system contracts and the faucet, like the
  matrix geneses. Users re-fund from the faucet and redeploy their contracts.
- **(a2) Carried state.** The old chain's accounts are folded into the new alloc at a cut height H.

**Tooling check (what exists, what it carries):**

| Tool | Client | Carries | Usable for a NEW genesis? |
|---|---|---|---|
| `n42-reth-state-dump --out` | gov5 `cmd/n42-reth-state-dump/main.go` | reth init-state JSONL: `{"root"}`, then per account address, balance, nonce, code, storage (`internal/snapshotjoin/jsonl.go:26-31`); plus the anchor header RLP and a manifest | **Input only.** It is a dump of the old chain, which can be converted into an alloc. No P1 check in this mode. |
| `n42-reth-state-dump --bundle` | gov5 | JSONL, header P, portable QMDB 0x03, header P+1, CommitQC, block P | No. P1 only (`internal/snapshotjoin/export.go:118-119`), same chain. |
| `n42-init-snapshot init/export/anchor` | rs `bin/n42/src/init_snapshot.rs` | builds a datadir at a chain's head from JSONL + header + QMDB slot log; checks the root against the header (`:4-22`) | No. It joins the SAME chain at its head. On P1 it runs the AM39 check (`:234`) and accepts only the 0x03 portable layout (`:353-358`). |
| `n42 init-snapshot` | gov5 `cmd/n42/initsnapshotcmd.go:69-73` | pivot of the same chain, QC checked against the genesis set | No. It refuses non-P1, and it is the same chain. |
| `n42-init-snapshot` | n42-26 `bin/n42-node/src/init_snapshot_main.rs` | balance, nonce, code, storage (`:265-296`), QMDB root check (`:110-128`) | No. It uses `EthereumChainSpecParser` (`:30,53`), so it cannot open a P1 genesis. |
| `n42-gov5-genesis` | rs `bin/n42/src/gov5_genesis.rs` | folds gov5's chainspec + alloc + genesis fields into a genesis rs loads, and checks the hash | Only partly. It converts the format, but the input is gov5's alloc file, not a state dump, and it writes no `n42Profile` or digest. |
| `n42-qmdb-export`, `n42-state-import-from-reth`, `reth-snapshot-export` | gov5 `cmd/` | QMDB slot log / reth import | Not inspected. They are same-chain tools. |
| `scripts/p1-config-digest.py` | rs | AM39 digest; `--check` | Yes: this is the last step. |

**No tool turns a state dump into a Profile-1 alloc.** (a2) needs one new script, estimated at
about 150 lines plus a test. It would:
- read the JSONL;
- write `alloc` entries (balance, nonce, code, non-zero storage);
- drop zero-valued slots (the standard refuses them: `refused_zero_value_storage`, `profile1.rs:962`);
- refuse or drop storage-only accounts (nonce 0, zero balance, empty code: A7, `profile1.rs:961`);
- refuse duplicate addresses and slots (AM39 rule 3a);
- overwrite the Prague system contracts with the standard's;
- re-add the faucet;
- emit the `config` block;
- run `p1-config-digest.py` to stamp `extraData`.

**Steps (a1 / a2):**
1. Owner decisions:
   - chain id (1144 or a new testnet id; AM41 reserves 4242 for injection rounds);
   - the validator set and keys;
   - T0;
   - for (a2), the cut height H and which accounts to carry (all, or only balances of accounts
     above a threshold, or a list).
2. Build the genesis from the standard template (section 5 of the standard), as the matrix
   geneses were built (`devnet/mx-genesis.py`). For (a2), first run the dump at H on a stopped
   gov5 member (`n42-reth-state-dump --out`) and the conversion script.
3. Stamp `extraData`: `scripts/p1-config-digest.py <genesis> --check` must pass. Have each client
   load it and compare the genesis hash (V12-style: rs `n42 init`, gov5 `n42 init`, n42-26 init).
4. Stop the old chain: all members, then the explorer indexer.
5. `init` a fresh datadir per member. Never reuse an old datadir: it carries the old genesis, and
   the AM39 header-0 check refuses it.
6. Start every validator with an operator vote floor of 0 (fresh keys, or keys that never signed
   on this chain; section 4). Start all members within one base timeout.
7. Gate: the closing-matrix checks for 30 min (equal headers, 0 refusals, every client leads, txhash
   and receipts). Then open the RPC and the faucet.

**Downtime:** for (a1), from the old chain's stop to the first block, about 30-60 min if the genesis
and binaries are staged beforehand. For (a2), add the dump (gov5 at H) and the conversion; for a
large state such as chain 94's ~35 GB database, this is hours and is unmeasured. The old chain can
keep running read-only while the new one is prepared, so the user-visible gap is only the switch.

**What happens to users' data:**
- **Tx history:** none on the new chain. Block numbers restart at 0, and old tx hashes and receipts
  do not exist there. Keep the old chain's archive (a frozen member plus its explorer) if history
  must stay queryable.
- **Balances and nonces:** (a1) lost, refunded by the faucet. (a2) carried as of H; transactions
  after H on the old chain are not carried.
- **Contracts:**
  - (a1) gone.
  - (a2) Code and storage are carried at the same addresses. Nonces are carried, so future CREATE
    addresses continue the same sequence.
  - Anything that depends on history breaks or resets: `block.number` and timestamps (vesting,
    timelocks), `BLOCKHASH`, and the EIP-2935/4788 history contracts (reset to the standard alloc).
    The same goes for contracts that store a chain id or a domain separator (EIP-712 permits,
    signatures over the old chain id stop verifying).
  - EOF contracts (chain 94 only) cannot be carried: P1 has no EOF (O10).
- **Wallets:** a new chain id (and RPC endpoint if changed). EIP-155 transactions signed for the old
  id are invalid on the new chain.

**Risks:**
- A very large alloc has not been tested in any client (genesis JSON parse time, memory, QMDB
  genesis build). Test: build the (a2) genesis and `init` it on each client before the cutover.
- The conversion script is new code on the state path; the root it gives is checked only by the
  three clients agreeing on the genesis hash.
- Mistakes in the genesis (keys, digest) surface at T0. This is mitigated by step 3 and a dry run on
  the devnet box.
- Missing the vote floor on a fresh key stalls the start (rs and gov5 abstain).

**Rollback:** restart the old chain's members from the backup taken in the freeze step, on their old
binaries. The new chain is abandoned. Transactions sent to the new chain are not carried back.

### (b) Keep the old chain, run the v1.3 binaries in non-P1 (legacy) mode

**Steps:**
1. Settle O-1: which genesis is live, and which client each member runs.
2. Run the settling test of section 1.4 on a local copy of the live genesis, with each client in the
   mode it would be deployed in. For n42-26, configure the validators and signing through env;
   for chain 94, regenerate with `--fork-time`.
3. Roll one member at a time (stop, swap the binary, start on the existing datadir). Existing
   datadirs need no vote floor (section 4).
4. Watch each roll (headers equal, no refusal) before the next.

**Downtime:** none for the chain if the fleet can lose one member at a time (n ≥ 4). Each member is
down for one restart.

**Risks:**
- None of the v1.3 P1 guarantees hold: no AM39 binding, no AM40, no AM36/E12 import checks, no AM41
  rewind guard, no P1 header and timestamp rules.
- The fleet keeps exactly the classes of defects that P1 was written to remove.
- v1.3 itself was never tested in legacy mode: no matrix round ran on a legacy genesis.
- For chain 94, EOF and the block-number forks mean a Rust member can diverge from gov5 on history.
- n42-26 in its default legacy mode does not join gov5/rs topics.
- AM43 differs between clients in legacy mode (section 1.6).

**Rollback:** swap the binaries back, member by member. Datadir caveat: unverified that a datadir
written by v1.3 opens again in v1.2. A v1.3 rs journal may already carry a vote-floor file and the
extended record, and a v1.3 n42-26 `vote_log.bin` has been zero-extended in place. Keep the
pre-upgrade backup.

### (c) Other options

- **(c1) Fork-time activation of P1:** not supported by any client (section 1.5). It needs new code
  and a standard amendment, estimated at 2-4 weeks per client. Not viable for this upgrade.
- **(c2) Dual run.**
  - Launch the new P1 chain (option a) next to the old one.
  - Keep the old chain running (or frozen) on its current binaries as a read-only archive with its
    explorer.
  - Announce the cutover and retire the old chain after N weeks.
  - Downtime: none. Cost: two fleets and two explorers for the overlap.
  - This is option (a) plus a soft landing, and it removes (a)'s rollback urgency.

### Recommendation (the drafter's, for the owner to decide)

**(a1) + (c2): a fresh Profile-1 regenesis with an AM39 genesis, and the old chain kept as a frozen
archive with its explorer for a fixed window.** Reasons:
- The standard's premise (owner, 2026-11-23) is that every native chain so far is a testnet and all
  restart from one new genesis.
- v1.3 is proven only on P1 geneses.
- Legacy mode is untested across clients, and on chain 94 it has known divergences (EOF, block-number
  forks).
- (a2) adds a new, untested tool on the state path; take it only if specific balances or contracts
  must survive. In that case, carry a reviewed list rather than the whole state.
- Option (b) is the fallback only if a regenesis is unacceptable, and only after the section 1.4
  mixed round passes.

---

## 3. Explorer impact

- **After a regenesis:**
  - Blockscout needs a new database, a full re-index from block 1 and a new `CHAIN_ID` /
    `NEXT_PUBLIC_NETWORK_ID`.
  - Its old database belongs to the old chain. Keep it with the archive instance, never point it at
    the new RPC: block numbers and hashes collide.
  - Keep `FIRST_BLOCK=1`: reth refuses to trace block 0 (`GenesisNotTraceable`,
    `docs/EXPLORER_RPC_PERF.md` section 6).
  - A fresh chain re-indexes in minutes. With the trace cache (`N42_TRACE_BLOCK_CACHE_TXS`, on by
    default) and `N42_RPC_BATCH_CONCURRENCY=16`, the node is not the bound (same doc, "In short").
  - Run the section 7 checklist of that doc on the new node.
- **Tracer pin:** Blockscout 9.x requires `INDEXER_INTERNAL_TRANSACTIONS_TRACER_TYPE=call_tracer`.
  - The node-side name `callTracer` crashes every internal-transaction batch (`BadMapError`;
    `docs/EXPLORER_RPC_PERF.md:31-35`).
  - n42-26's `docker/blockscout.env` had `callTracer` at line 18 (still so in the stale local checkout
    `9b75e13`).
  - At origin/main and `ef7b0fc` it is fixed: line 18 is now a comment, and line 22 reads
    `INDEXER_INTERNAL_TRANSACTIONS_TRACER_TYPE=call_tracer` (n42-26 commits `b12059f`, `d875ee8`,
    PR #87).
  - gov5's `deployments/explorer/config.env` does not set the variable.
  - **Action:** deploy the explorer from n42-26 origin/main or later, or set the variable
    explicitly in whatever env file the deployment uses. Check it after start (internal
    transactions appear, no `BadMapError` in the indexer log).
- **Image pin:** n42-26's `docker/docker-compose.blockscout.yml` uses `:latest` for blockscout,
  frontend and verifier (`:40,46,65`). Pin a tested 9.x tag for the testnet so a re-index is
  reproducible.
- For option (b) no re-index is needed. Only the tracer fix applies (restart the indexer; a re-fetch
  of internal transactions for blocks it failed on may be needed).

---

## 4. Operator instructions

Coordinator's ruling (2026-11-30), as written: the operator rule is the same for ALL clients. A
validator starting from a fresh or wiped consensus datadir on a legacy hotstuff chain MUST be given a
vote floor ≥ the highest view it may have voted in before. Without the floor, a wiped validator can
equivocate in views it voted in before the wipe.

- **Every new or re-synced validator** (fresh consensus datadir), on any chain, P1 or legacy, starts
  with an operator vote floor. Use 0 for a key that has never signed on this chain; otherwise use a
  view ≥ its last possible vote. Without the floor:
  - **rs and gov5 abstain**: Timeouts only, never a vote or a proposal (rs `persistence.rs:259`,
    gov5 `service.go:2667-2669`).
  - **n42-26 votes at once at floor 0 on a legacy chain** (`main.rs:4376-4379`). For a key that
    signed before the wipe, this is the equivocation case the rule exists to prevent.
- Per client:
  - rs: `h2_validator --consensus.vote-floor <v>` (`h2_validator.rs:217-218`)
  - gov5: `--consensus.vote-floor <v>` (`cmd/n42/cmd.go:150`)
  - n42-26: `N42_CONSENSUS_VOTE_FLOOR=<v>` (`main.rs:2620`)
- **Existing datadirs need nothing.** A journal present means it binds.
- Never copy or delete part of a consensus journal. A partial journal refuses the start in rs and
  n42-26 (AM43 rule 5).
- After a regenesis (option a), every member starts fresh, so every member needs the floor (0).

**v1.4 item (added here, from the coordinator's ruling):** AM43 outside Profile 1. Decide whether
legacy mode abstains too (today rs and gov5 do, n42-26 does not), and unify the operator floor's name
(flag versus env).

---

## 5. Memory knobs

Pending mem-rs8 verdict (~09:30 EST 2026-11-30).

---

## 6. Open items for the owner

| # | Item |
|---|---|
| O-1 | The live testnet genesis (file, sha256, chain id) and the client and commit of each member |
| O-2 | Choice of option: (a1)+(c2) recommended; (a2) only with a list of what must be carried |
| O-3 | Chain id of the new testnet (1144 per the standard, or another) and the validator keys |
| O-4 | n42-26's final v1.3 build (ef7b0fc is unmerged) |
| O-5 | How long the old chain's archive (node + explorer) stays up |
