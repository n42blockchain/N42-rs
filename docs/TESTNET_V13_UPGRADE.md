# Testnet regenesis on Profile 1 with the v1.3 builds: runbook

> **Superseded for chain 94 (2026-12-05).** The chain-94 cutover does not use this regenesis runbook:
> the live chain continues from gov5's checkpoint bundle, and its steps for every client are in the
> operators' manual `OPERATORS_CHAIN94_CUTOVER.md` (kept outside this repository, beside the client
> checkouts). This document is kept as the record of the 2026-11-30 regenesis plan only.

Status: RUNBOOK, 2026-11-30. The owner chose the path (below). Nothing here has run on the testnet.
**The live cutover (section 2, phase C) needs the owner's go, given in the n42-rs session.** Merging this
document into main needs the same go.

## 1. Decision (owner, 2026-11-30 07:10, relayed by n42-58)

- Run the latest genesis: a **fresh Profile-1 regenesis** (option (a1), Appendix B) on the v1.3 finals.
- **No state is carried**: no carry was requested. Users re-fund from the faucet and redeploy.
- The **old chain stays as a frozen archive with its explorer** (option (c2)). Keep
  it **at least 90 days** after the cutover, then reviewed; deleting it needs a separate explicit decision (O-5).
- Option (b) (v1.3 binaries in legacy mode on the old genesis) is not taken. Its analysis stays in Appendix A for
  the record.

### 1.1 The binaries (deploy these files, do not rebuild)

**Pins moved 2026-12-04 (n42-b2, owner decision delegated): baseline after round 2.** The trio is now gov5
`5e73544161cea2e0aedfcbd13f69264d0e201752`, rs main `afc3f1723588b9833e5c1587673a1c09e792bb40`, n42-26
`0fd38f60bfbbd3227e66bcdc016b6eca98e1c97b`, replacing `b7bce74f` / `9f1928175` / `2d323a1f` (whose gov5 pin stalls
a follower on big blocks). This is the baseline only: the chain-94 cutover pins are the versions that pass mxcp1,
a separate ruling. New since the previous trio: V14-1 view reports on the wire in all three clients, gov5's follower
stall fix (`d204a752`), n42-26's P1 header gate on reth intake and isolated devp2p.
Evidence, mixed round **mxr2** (2026-12-04 01:45-02:12, gov5 0 + follower, rs 1-2, n42-26 3-4): full port check
(59 ports) clean; every member led (32/34/34/34/34); headers 0..168 equal on all six RPCs; block 38 with 20,935
transactions (45,000 sent, 0 rejected, backlog drained in 34 s), the gov5 follower 0 blocks behind with a 125 ms
import; one restart per client resumed from its journal; one journal wipe per client recovered through V14-1 view
reports drawn from both other clients (rs 2 floor 108, first vote 23 s; gov5 0 floor 131, 37 s, whole datadir
re-initialised; n42-26 4 floor 150, 31.9 s), 0 Round-1 votes at or below any floor; zero bad lines on all three.
Pre-round **mxpre2b**: block 35 with 27,044 transactions, 0 rejected, follower lag 0, headers 0..93 equal.

| Client | Binary | sha256 |
|---|---|---|
| n42-rs `afc3f1723` | `n42` (`/data/n42-build/bin-rs-afc3f17`) | `b0bf9ceabd9b668850f8f174867490d6b0249f23139b96f2fc050570daa29322` |
| | `n42-init-snapshot` | `a61892d78a8bf9529f6ae5b492298292a53a6be1151866a630ec61e2ec83c4c9` |
| | `examples/h2_validator` | `bdc1e3d4fbb0bcc96a958572fc49464e91943bc1299801396db1c36e9ce91ce8` |
| | `examples/h2_keygen` | `442e4a60c5cda415f4e742fcb4e34f3b4bcf5e3316c3bf5bd6a1a576487872d0` |
| gov5 `5e735441` | `n42` (`gov5-work/p1mixed/bin/n42-5e735441`) | `b0085032a290376a2f318e091bc9b756b0279b9dfba50790abb1fff3be4c5cb2` |
| n42-26 `0fd38f6` | `n42-node` (`bin-v13-n42-26/n42-node-pin-0fd38f6`) | `0fb92350a060880ab2d4534d837a7a78845223bf02bbf8d3c9bdfb983a8fcc7e` |

The table below is the previous (2026-12-01) trio, kept for history.

**Previous pins, 2026-12-01 (n42-90, owner decision delegated): the P1 includability final rule.** The trio is now
gov5 `b7bce74f5bed2f83682262c9418035a5dbc8526a`, n42-26 `2d323a1fcf9ec5afc7f5a03be13490d27e3e6aba`, rs main
`9f1928175`, replacing `9d2c521a` / `1e35881` / `cc2b119c3`. This is the pin, not the live cutover (no testnet action).
Evidence, mixed round mxpin2 (8 s P1 genesis, gov5 0 + follower, rs 1-2, n42-26 3-4): every client led (gov5 35,
rs 71, n42-26 71), headers 0..177 equal on all six RPCs, S6 with a 24,232-transfer backlog drained without a stall,
one restart per client rejoined, zero refusal / mismatch / deferred-check lines. Binaries that ran it:

| Client | Binary | sha256 |
|---|---|---|
| n42-rs `9f1928175` | `n42` (`/data/n42-build/bin-rs-9f19281`) | `674eef3b7be911ac650f1b24dae05ead7761915340156e5e0cc150b153865f71` |
| | `n42-init-snapshot` | `0e366a3fdb66c1e27464f82bd44af215a3ba6c223720e136e38755bf4eb0e859` |
| | `examples/h2_validator` | `728268d4eefcd67439c46b02700105a674e7d73ba526449cf6c79ef5d424138b` |
| | `examples/h2_keygen` | `37d798033f3fd3b9f3b4718fe95027130935a9d61dcf55e3b46a2e7d63eb36ef` |
| gov5 `b7bce74f` | `n42` (`gov5-work/p1mixed/bin/n42-b7bce74f`) | `4e69a894ec430869403c26a7c64fee7f6886af39390e2adec6ff46decf17d044` |
| n42-26 `2d323a1` | `n42-node` (`bin-v13-n42-26/n42-node-pin-2d323a1`) | `64ea1b86fc9d5143210cad5c5591b3028c57a5c6ccbf7d1ac56fdcd4e9af1b7f` |

The 88 S6 submissions the rs RPCs rejected in mxpin2: a transaction-pool cap, not a defect. The error text was
not recorded there; the mxcut2 rehearsal recorded it (`txpool is full`, -32003, reth's 10,000-per-subpool
default) at 8 transactions per sender, and mxpin2 sent exactly 16 per sender (reth's per-sender cap). The rs start
command now sets the caps (Phase S, "Transaction pool caps"). The table below is the previous
(v1.3.1) trio, kept for history; the start flags and key rules in section 2 were written against it.

The tested binary is what deploys, as with every v1.3 merge. Record the sha256 on every host before start.

| Client | Commit | Binary that ran the matrix | sha256 |
|---|---|---|---|
| n42-rs | main `cc2b119c3` (v1.3.1: mxv131's `843fc3cae` + `feat/rpc-gzip-request` + the mxv131 status record; release build, `/data/n42-build/bin-v131m`) | `n42` (tr1 / tr1c) | `962c8a23241348aedf12234674518187a6f182a31e66f3ec7bbe718e191d0016` |
| | | `examples/h2_validator` (`--bls-key-file`; tr1 / tr1c) | `59b5bacf5a4e44cec31ed305489c025676bc3f9fc6a3843487d69038b9908484` |
| | main `a328a0100` (tool only, not part of the round-tested pair) | `examples/h2_keygen` (`h2_keygen-a328a0100`: key files 0600 at creation, `--libp2p-peer-id-file` / `--bls-public-key-file`) | `2e0ff9e25af425a3f1092d5a3c76a1cb9e36154bfdcb1a916d7ee1339cd2da14` |
| gov5 | v1.3.1c main `9d2c521a` (v1.3 + the QMDB twig-0 fix `82a4bba1`, 2.1, + v1.3.1 / AM44 G1-G8); the round-tested commit, **not gov5 main** (main moved on to `c9c022c3`: v1.4 unwind marks and the replay branch, not through a mixed round) | `n42` (`catchup/bin/n42-main-9d2c521a`; mixed round mxv131) | `981a96aee8d9ec321ce2cc2caf92a715082965774f8ff1233de03395007d6379` |
| n42-26 | v1.3.1 `1e35881` (fix/v131-consensus `20f82ca` + main `546e08e`, #89) | `n42-node` (`n42-node-v131-1e35881`; mixed round mxv131) | `7dfb6dc42aa6b381e36cbe89d56fad2bc99c918b93f54ea55dcb1b90a012c714` |
| | main `fdf5d6f` (PR #91; tool only, not part of the round-tested node) | `n42-keygen` (`n42-keygen-fdf5d6f`: key files 0600 with create_new, secrets never printed) | `114205148b8254014466956d99482b8df8400a0274a3375e5ae850fc265d9257` |

mxv131 ran the rs consensus code of `fix/v131-paper` (`f14960773`). main `cc2b119c3` is that code merged with
`feat/rpc-gzip-request` (gzip-compressed JSON-RPC requests, its own test 3/3) and the F-2 key-file start (bkf1), so
n42-58 ruled that the deployed build is checked by a mixed rehearsal on the 1.1 trio instead of a further matrix
round: tr1 and tr1c (section 4) ran exactly the files and sha256 above. The rs binaries are a release build: the AM41 injectors (`--test-equivocate`, the netfault hooks) are compiled
out and the binary refuses a genesis without the AM39 digest.

### 1.2 Layout

The tested shape is n = 5, f = 1, quorum 4, in this leader order (every v1.3 closing and C-leg round):

| Index | Client | Note |
|---|---|---|
| 0 | gov5 | |
| 1, 2 | n42-rs | |
| 3, 4 | n42-26 | |

Any member can be down and the chain still commits (quorum 4 of 5); two down stalls it. A different n or order
is allowed by the standard (n >= 4) but was not run cross-client; keep this one unless the owner decides
otherwise (O-3).

Per member: one host (or one isolated user on a shared host), its own execution-layer datadir, its own
consensus datadir, its own keys. The validators' RPC stays private. Public RPC and the explorer go to a
**non-validator follower** (a gov5 node without a BLS key: the shape gov5 node 4 had in rounds e9i and e8282),
so a public RPC load cannot slow a validator.

---

## 2. Runbook

Times are relative to T0, the genesis timestamp. Every step has a check; do not go on past a failed check.

### Phase K: keys (each operator, on the member's own host; at least two days before T0)

K1. Each validator operator generates its BLS key with its own client's tool, on the host that will run it.
    The secret never leaves that host.
  - rs: `h2_keygen --count 1 --out-dir <dir>`, run as the user the validator will run as. It creates
    `validator-0.key` (the 32-byte secret, hex) with mode 0600, owned by that user, and `validators.json` (the
    public key; its `address` is a placeholder). `h2_validator --bls-key-file` refuses a key file with any
    group or other bit or another owner, so keep it that way (`chmod 600`, `chown <validator user>`).
  - n42-26: `n42-keygen bls --out <dir>/bls.hex` (prints `blsKey 0x…` for K4) and `n42-keygen p2p --out
    <dir>/p2p.hex` (prints `peerId 12D3KooW…`), as the validator's user. The BLS secret is redrawn until n42-26's
    own parser accepts it; files are created 0600 with create_new, an existing file is refused, the secret is
    never printed; `n42-keygen bls-pubkey <file>` / `p2p-id <file>` read an existing file. The tool is n42-26 main `fdf5d6f` (PR #91), release binary
    `n42-keygen-fdf5d6f`, sha256 `114205148b8254014466956d99482b8df8400a0274a3375e5ae850fc265d9257`; the node binary stays
    `1e35881`. Without the tool: a raw 32-byte hex file with the top nibble cleared,
    `(umask 077; openssl rand -hex 32 | sed 's/^./0/' > bls.hex)`, and the public key from
    `n42-keygen bls-pubkey` or rs's `h2_keygen --bls-public-key-file bls.hex`. The plain `openssl rand -hex 32`
    is NOT enough: about 55% of 256-bit values are at or above the BLS12-381 group
    order r (`0x73ed…0001`), and n42-26 then exits with an invalid-key error (found in the tr1 rehearsal). Since
    v1.3.1 (`1e35881`, #89) n42-26 refuses a key file, keystore or password file that is not a regular file, has
    any group/other bit, or has another owner; `stat -c '%a %U' bls.hex` showing `600 <user>` stays as the
    pre-check. Use `N42_KEYSTORE_PASSWORD=@<path>` (that file 0600 too), never the password inline.
  - gov5 (v1.3.1c `9d2c521a`): `cmd/n42-blspool` (it prints its seed: treat its whole output as secret). The
    secret goes to `<d>/keystore/bls_<address>.key` (hex), mode 0600, owned by the validator's user; gov5
    refuses any other mode or owner.
K2. Each operator chooses the validator's **reward address** (the block coinbase): an account the operator holds
    the key of.
K3. Each operator creates the libp2p node key and posts its peer id.
  - rs: a 32-byte secp256k1 key in a file (`--node-key <path>`), made as `(umask 077; openssl rand -hex 32 > node.key)`.
    `h2_keygen --libp2p-peer-id-file node.key` prints the id (rs main `a328a0100`; `-` reads stdin). The file must
    be 0600; the secret never reaches a command line. Do not use the older `--libp2p-peer-id <hex>` /
    `--bls-public-key <hex>` forms: they put the secret in `/proc/<pid>/cmdline` (they print a WARN).
  - gov5: `<d>/network-keys` (hex secp256k1), mode 0600 and owned by the validator's user (refused
    otherwise); `cmd/peerid` prints the id.
  - n42-26: a raw 32-byte hex file made like its BLS key, passed as `N42_P2P_KEY=@<file>`.
  Every key file is mode 0600 and owned by the member's user.
K4. Each operator posts, for its member: index, `address`, `blsKey` (48-byte public key), peer id, and the
    host:port others dial. Nothing secret. **This list is the only way peers find each other at cutover**: every
    start command names every other member by exactly these multiaddrs (rs `--peer`, gov5 `--p2p.peer`, n42-26
    `N42_TRUSTED_PEERS`); there is no DNS name, no bootnode, no discovery (mDNS, DHT and devp2p discovery are off)
    and no auto-connect. A changed host:port is a new K4 post and a new S9 dial check.
K5. The owner chooses the **faucet address**, whose key the owner holds. The standard's faucet
    `0x42e9…586e` is a test account: gov5's test load generator funds its senders from it, so its key is not
    secret. The genesis script refuses it unless told otherwise.
    **Chosen (2026-11-30): `0x8383C37A00b81614090c595d9E7E45801178d4b8`** (EIP-55). The key was generated on the
    owner's box, mode 0600, outside every repository; only the owner holds it. Nobody asks for it or copies it.
    G2 passes `--faucet 0x8383C37A00b81614090c595d9E7E45801178d4b8`.

### Phase G: genesis (coordinator; at least one day before T0)

G1. Assemble `vals.json` in the leader order of 1.2: `[{"address": "0x…", "blsKey": "0x…"}, …]`.
G2. Choose T0 (epoch seconds, at least one day after G5, so every operator can stage) and the chain id. The
    standard's id is **1144**. The matrix closing rounds also used 1144, but on a local box with test keys and
    different geneses, so nothing collides. 94, 95, 1142, 1143 are retired; 4242 is for injection rounds.
G3. Cut the genesis:

    python3 -I scripts/p1-testnet-genesis.py --validators vals.json --t0 <T0> --chain-id 1144 \
        --faucet <faucet address> --out genesis-testnet-1144.json

  - It starts from gov5's V1 vector genesis (`crates/n42/qmdb-reth/testdata/profile1/gov5/V1/genesis_8s.json`).
    That is the standard alloc (the four Prague system contracts and the faucet) and the timing every v1.3
    mixed round ran on: `baseTimeoutMs` 24000, `blockIntervalMs` 8000, `maxTimeoutMs` 96000, `leaderTenure` 1,
    `epochLength` 10800, `gasLimit` 480M, committee pool 200000 / 512.
  - It replaces only: the chain id, the validators, a random committee-pool `seedHex` (printed; pass
    `--seed-hex` to reproduce a cut), the faucet, the timestamp.
  - It stamps `extraData` with the AM39 configDigest (`scripts/p1-config-digest.py`), checks with `--check`, and
    checks that the timestamp is not in the digest.
  - It refuses: fewer than 4 validators, duplicate addresses or keys, `h2_keygen`'s placeholder addresses, a
    retired chain id, the test faucet, an existing output file.
  - Same inputs give the same file (checked: two cuts with the same seed have the same sha256).
G4. **Cross-client genesis check.** Each client inits the file on a scratch directory and posts the genesis hash.
    All three must be equal; otherwise stop.

    rs:     n42 init --datadir <scratch> --chain genesis-testnet-1144.json      # "hash=0x…"
    gov5:   n42 init --data.dir <scratch> --chain private --profile n42 genesis-testnet-1144.json
    n42-26: n42-node init --chain genesis-testnet-1144.json --datadir <scratch>

  Dry run 2026-11-30 with throwaway keys on the three binaries of 1.1: two cuts (the test faucet, and a new
  faucet with a fixed seed) each gave one hash on all three clients (`0x27097853…511b8d69`,
  `0x15ebb462…65bbe625`).
G5. Publish the file and its sha256 to every operator. From here the file is frozen. Any change (a key, T0, the
    faucet) is a new cut and repeats G4.

### Phase R: rehearsal (operators, on the real hosts; T0 - 1 day or earlier)

R1. Make a rehearsal copy: the G5 file with only `timestamp` changed to the rehearsal start (the digest does not
    cover it, so `extraData` stays valid; `p1-config-digest.py <copy> --check` must still pass). Its genesis
    hash differs from the real one. Every H2-v4 signature binds `chainId ‖ genesisHash` (E10), so nothing signed
    in the rehearsal is valid on the real chain, and the real chain still starts every key at floor 0.
R2. Run phase S and phase C steps C2-C4 on it, with the real keys and hosts, for 30 minutes.
R3. Then stop every member and **delete the rehearsal datadirs entirely**: the execution layer and the whole
    consensus datadir. The real chain starts from fresh datadirs (S2), never from a rehearsal one.

### Phase S: staging (each operator; T0 - 60 min to T0 - 10 min)

S1. Install the binaries of 1.1 and check their sha256.
S2. Init a fresh execution-layer datadir from the G5 file (G4's commands, on the real datadir path). Check the
    hash equals G4's. Never reuse an old chain's datadir: it holds the old genesis and the AM39 header-0 check
    refuses it.
S3. Write each member's start command (below) with **the operator vote floor 0** (section 4). This is correct
    for every member: the genesis is new, so no key has signed anything on this chain (E10 binds the genesis
    hash; this holds also for a key that signed on the old chain or in the rehearsal).
S3b. Every key file (BLS keys, node / network keys, keystore files, the JWT) is written under `umask 077`, and the
    operator checks each mode (`stat -c '%a %U'`: `600` or `400`, owned by the process user) before the first start.
    v1.3.1 binaries refuse a wider key file (gov5 9d2c521a, n42-26 #89, rs `--bls-key-file`); gov5's own control
    script wrote network-keys at 0644 until 2026-11-30, which the new rule caught.
S4. Create the JWT secret private: `(umask 077; openssl rand -hex 32 > jwt.hex)`. reth writes a missing
    `jwt.hex` and its `discovery-secret` with the process umask, so create the first yourself and
    `chmod 600 <el>/discovery-secret` after the first start (the EL's devp2p is unused, but the file is a key).
S5. The old chain keeps running throughout phase S.
S6. **One validator key, one process, at every moment.** Never run a second process with a member's validator
    key: no copy of its datadir, no rehearsal datadir started with the real key, no "quick check" beside the live
    member. Before every start (C2, a restart, a move):
  - **every** port the member binds is free (`ss -ltnup | grep -E ':<port> '` prints nothing for each), not only
    RPC, auth and p2p: rs's body port (the consensus p2p port's block-body listener, `31700+i` in the rehearsals),
    the execution layer's devp2p port (`--port <p2p-el>`, TCP and UDP), n42-26's reth p2p port and
    `N42_STARHUB_PORT`, gov5's `--p2p.udp-port`, and a follower's RPC/WS/auth ports. The 2026-12-03 rehearsal
    mxcut1 aborted at T0-60 on exactly this: a foreign devnet held the rs body ports 31700-31703;
  - for an **n42-26** member, its datadir holds no `epoch_schedule.json` (`ls <datadir>/epoch_schedule.json` fails):
    from candidate `0fd38f6` on a Profile 1 node refuses to start with one, so check before upgrading a host;
  - no other process holds the key file or the datadir (`fuser -v <key file> <datadir>/*` or
    `lsof +D <datadir>` prints nothing; and no process anywhere on the host or fleet was started with that key);
  - if a key may have signed from anywhere else (a copy, a rehearsal with the real key, a host that was not
    confirmed down), start that member with floor = fleet view + 2 (section 4), not floorless.
S7. **Stop a node by its own pid.** Take the pid of the node process itself (`readlink /proc/<pid>/exe` names
    the client binary), not `$!` of a `setsid`, `nohup`, `taskset` or shell wrapper: a signal to the wrapper can
    leave the node running. After the stop, confirm the pid is gone and the ports are free.

S8. **Clock check on every host (bound 200 ms, decided 2026-12-01; T0 - 30 min).** Run `chronyc tracking` (or
    `timedatectl timesync-status`) on every host that carries a member and record `System time` and the sync
    state. Each host must be synchronised to NTP with an offset of at most 200 ms. The chain's timestamp rules
    (8 s slots, 24 s base timeout) and the first block's header time are judged against the local clock, so a
    skewed host refuses or is refused. A host over the bound is fixed (or its member moved) before C2; if it
    cannot be fixed by T0 - 10 min, do not start (C3b).
S9. **Pairwise dial check (T0 - 25 min).** Every host must reach every other host's member p2p port, in both
    directions, so n x (n - 1) = 20 probes for five members. Per target, start a throwaway listener on the
    member's p2p port (`nc -l <p2p>`), probe it from each other host (`nc -zv -w 3 <host> <p2p>`), then stop the
    listener by its own pid (S7) and confirm the port is free again (S6) before C2. The multiaddrs in the start
    commands must be exactly the ones probed (host, port). Record the 20 results. A failed pair is a firewall,
    routing or address mistake: fix it before C2 (R2's rehearsal ran the same pairs with live members).

S10. **Process environment check (after every start: C2, C5's follower, every restart, C3c's relaunch, C7's
    next start).** Each client's Profile-1 env check at its pin is a **denylist**: experimental `N42_*` modes not
    on the list are accepted silently on a P1 genesis (pin audits of 2026-12-01: gov5 `9d2c521a`, n42-26
    `1e35881`, rs `cc2b119c3`; among them a state-read routing with a known reader/eviction race, bench build
    and import paths, a `N42_PROFILE` that turns on rs's whole bench stack, and a keep-voting-after-Invalid
    switch). So the operator checks the environment each process actually received. Start every process from a
    clean environment (`env -i PATH=… HOME=… <the variables below> <command>`) and, within one minute of each
    start, run the check for that process's pid (S7: the node's own pid). **It must print nothing.** If it prints
    anything: stop that process (S7) at once. For a **member**, keep its datadirs exactly as they are and report
    to the coordinator before any restart: it may already have voted or written state under the wrong mode, so a
    silent clean restart is not enough (the coordinator decides, with the journal and logs, whether it restarts
    from that datadir, with a floor, or from a fresh one). For the **follower**, a clean restart is enough:
  - **gov5** (member and follower): allowed `N42_SYNC_ANCHOR=enforce`, `N42_MDBX_SYNC=durable` (both optional).

        tr '\0' '\n' < /proc/<pid>/environ | grep '^N42_' | grep -vxE 'N42_SYNC_ANCHOR=enforce|N42_MDBX_SYNC=durable'

  - **n42-rs** (both processes, `n42` and `h2_validator`): allowed `N42_SYNC_ANCHOR=enforce`,
    `N42_SETTLEMENT_TAGS=split` (both optional; both the defaults). `MALLOC_CONF` is allowed only in the form the
    binary sets itself when it re-execs (`narenas:<n>,background_thread:true`); `LD_PRELOAD` and
    `CONSENSUS_SIGNER_PRIVATE_KEY` are refused. The memory defaults the binary applies in-process do not appear
    in `environ` and are not set by the operator (section 5).

        tr '\0' '\n' < /proc/<pid>/environ | grep '^N42_' | grep -vxE 'N42_SYNC_ANCHOR=enforce|N42_SETTLEMENT_TAGS=split'
        tr '\0' '\n' < /proc/<pid>/environ | grep -E '^(RETH_|RAYON_|TOKIO_|TWIG_|OTEL_|LD_PRELOAD=|CONSENSUS_SIGNER_PRIVATE_KEY=|MALLOC_CONF=)' \
          | grep -vxE 'MALLOC_CONF=narenas:[0-9]+,background_thread:true'

  - **n42-26** (`n42-node`): allowed exactly the start set of its command below, from its pin audit:
    `N42_VALIDATOR_KEY` (`@file` form) or `N42_FOLLOWER_MODE=1`, `N42_P2P_KEY` (`@file`), `N42_TRUSTED_PEERS`,
    `N42_DATA_DIR`, `N42_CONSENSUS_PORT`, `N42_STARHUB_PORT`, `N42_LISTEN_IP`, `N42_ENABLE_MDNS=0`,
    `N42_ENABLE_DHT=0`, `N42_MEM_LOG_SECS`, `N42_CONSENSUS_VOTE_FLOOR` (C2 and a wiped restart only),
    `N42_NO_AUTO_CONNECT=1`. Not `N42_H2_IDENTIFY_PRIVATE` (proxy rounds only; the localhost rehearsals set it,
the testnet start set must not) and not `TWIG_NO_SIMD`
    (cross-CPU test rounds only).

        tr '\0' '\n' < /proc/<pid>/environ | grep -E '^(N42_|TWIG_)' | grep -vE '^N42_(VALIDATOR_KEY=@|P2P_KEY=@|TRUSTED_PEERS=|DATA_DIR=|CONSENSUS_PORT=|STARHUB_PORT=|LISTEN_IP=|MEM_LOG_SECS=|CONSENSUS_VOTE_FLOOR=)|^N42_(FOLLOWER_MODE=1|ENABLE_MDNS=0|ENABLE_DHT=0|NO_AUTO_CONNECT=1)$'

  Record the (empty) output per process and start in the operator log. The client binaries will refuse unknown
  `N42_*` names themselves from v1.4 (V14-4); until then this check is the guard.
S11. **Command-line check (with S10, same moments).** From `tr '\0' ' ' < /proc/<pid>/cmdline`:
  - every rs `h2_validator` **contains** `--chain <the testnet genesis>` and contains none of `--chain-id`,
    `--genesis`, `--validators`, `--bls-key ` (the literal form; `--bls-key-file` is the required one), a
    `--node-key` that is not a path to a 0600 file, `--el-ingest`, `--direct-block-push`, `--body-port-offset`.
    At the pin an `h2_validator` started without `--chain` skips the Profile-1 env check, header rules, datadir
    requirement and vote rules, so this is the item that matters most;
  - every rs `n42 node` contains none of `--debug.`, `--dev`, `--ethstats`, `--engine.allow-unwind-canonical-header`,
    `--engine.state-root-fallback`, `--engine.accept-execution-requests-hash`, and no `debug`, `admin` or `trace`
    in `--http.api` / `--ws.api`; every `--http.addr`, `--ws.addr`, `--authrpc.addr` is `127.0.0.1`;
  - gov5 member and follower: none of `--parallel-evm`, `--allow-insecure-unlock`, `--unlock`, `--password`,
    `--lightkdf`, `--dev.txgen` (except the faucet service's own process), `--ingest`, `--dev`, `--ethdev`,
    `--testnet`, `--state.qmdb-history.reseed`, `--sync.catchup-pipeline`, `--sync.defer-history`,
    `--pprof` off loopback, `--http.corsdomain '*'`, `--ws.origins '*'`, and no `debug`, `admin`, `personal`,
    `txpool` in `--http.api` / `--ws.api`; `--http.addr`, `--ws.addr`, `--mobileverify.http` and `--pprof` (if
    present) bind 127.0.0.1; `--consensus.vote-floor` only on C2's start. Its config file (if any)
    has no `prefetch` (or `false`), no `parallel_evm` (or `false`) and no `layered_db.enable`;
  - n42-26 `n42-node`: no reth `--debug.*` flag (not gated at its pin); `--engine.persistence-threshold 0` is
    allowed (the binary requires 0); `--http.addr` and `--authrpc.addr` are `127.0.0.1`, and `N42_LISTEN_IP` (its
    StarHub listener) is 127.0.0.1 or the operator's firewalled interface.
  - `--consensus.vote-floor` (rs, gov5) or `N42_CONSENSUS_VOTE_FLOOR` (n42-26) appears only on C2's start and on
    a wiped restart under section 4, never on an ordinary restart (C7).
S12. **CPU check (every member and follower host; at O-1 and again at T0 - 30 min).** Record `lscpu | grep -E
    'Model name|Flags'` per host in O-1. `grep -c -w adx /proc/cpuinfo` and `grep -c -w bmi2 /proc/cpuinfo` must
    both be non-zero on every host: the gov5 binary of 1.1 is built with blst's `-D__ADX__` (it executes
    ADX/MULX instructions unconditionally; `GOAMD64=v1` otherwise) and the n42-26 binary baked in ADX from its
    build host. The rs binaries are portable (plain release build, no `target-cpu`; blst built `portable`, which
    selects ADX/MULX at run time), so their minimum is x86-64-v1 and AVX2, AVX-512, SHA-NI, BMI2 and ADX only
    make them faster. Requiring ADX and BMI2 on every host keeps a member movable between clients. A host without
    them does not run a gov5 or n42-26 member.

Start commands, as the v1.3 matrix ran them (ports and paths are placeholders; bind validator RPCs to localhost):

- **n42-rs** (two processes per member; start the execution layer first):

      n42 node --datadir <el> --chain genesis-testnet-1144.json \
        --authrpc.addr 127.0.0.1 --authrpc.port <auth> --authrpc.jwtsecret <jwt.hex> \
        --http --http.addr 127.0.0.1 --http.port <rpc> --http.api eth,net,web3,txpool \
        --port <p2p-el> --disable-discovery --max-inbound-peers 0 --max-outbound-peers 0 --disable-tx-gossip \
        --txpool.pending-max-count 50000 --txpool.queued-max-count 50000 --txpool.max-account-slots 64 \
        --ipcdisable
      h2_validator --datadir <consensus> --chain genesis-testnet-1144.json --index <i> \
        --bls-key-file <validator-0.key> --node-key <node.key> \
        --el http://127.0.0.1:<auth> --el-rpc http://127.0.0.1:<rpc> --jwt <jwt.hex> \
        --listen /ip4/0.0.0.0/tcp/<p2p> --propose --peer <multiaddr of every other member> \
        --consensus.vote-floor 0

  Never use `--bls-key <hex>` on the testnet: it puts the secret on the command line, where
  `/proc/<pid>/cmdline` shows it to every local user (the validator prints a WARN when it is used). Pass
  `--node-key` as a path too, never as a literal. Defence in depth: one user per validator, and `/proc`
  mounted with `hidepid=2` on shared hosts.
- **gov5**: `n42 --chain private --profile n42 --data.dir <d> --engine.miner --engine.etherbase <address>
  --p2p.no-discovery --p2p.tcp-port <p2p> --p2p.peer <multiaddr> … --http --http.addr 127.0.0.1 …
  --consensus.vote-floor 0`, BLS secret in `<d>/keystore/bls_<address>.key` (mode 0600), node key in
  `<d>/network-keys`. The follower for public RPC and the explorer: the same without `--engine.miner`, the
  keystore and the floor; its exact form is below.
- **gov5 follower** (public RPC and explorer, O-3; binary `9d2c521a`; gov5's form, 2026-11-30). No BLS key, no
  `--engine.miner`, no `--engine.etherbase`, no `N42_*` env. Init once:
  `n42 init --data.dir <D> --chain private --profile n42 <testnet genesis.json>`. Its only key is
  `<D>/network-keys` (libp2p), written under `umask 077` (mode 0600, owned by the process user). There must be no
  `<D>/keystore/bls_*.key`: the follower holds no validator key. Run:

      n42 --chain private --profile n42 --data.dir <D> \
        --p2p.no-discovery --p2p.tcp-port <tcp> --p2p.udp-port <udp> --p2p.min-sync-peers 0 --p2p.max-peers 16 \
        --p2p.peer <member0 multiaddr> … --p2p.peer <member4 multiaddr> \
        --http --http.addr 127.0.0.1 --http.port <rpc> --http.api eth,web3,net --http.corsdomain <explorer origin> \
        --ws --ws.addr 127.0.0.1 --ws.port <ws> --ws.api eth,web3,net --ws.origins <explorer origin> \
        --mobileverify.http 127.0.0.1:<mport>

  The public API is `eth,web3,net` only: no `txpool`, `debug` or `admin`, and pprof stays off. `<rpc>` and `<ws>`
  bind 127.0.0.1 (or the interface only the proxy reaches): a reverse proxy with rate limits serves them, and
  **only the proxy listens publicly**. `--p2p.min-sync-peers 0` matches
  the members; the follower syncs by HotStuff catch-up from them. S6/S7 apply: before the start, check that no
  other process holds `<D>` (its LOCK) and that the ports are free. The key-holder check does not apply, since
  there is no BLS key. Memory: like a validator (gov5 1.1-1.9 GB anonymous, section 5) plus the RPC load. 
  `n42_lowestAvailableBlock` (CP1 section 7) is **not** available on the pinned `9d2c521a` and is not part of the
  v1.3.1 testnet launch. It comes only with a later pin change to a gov5 build that has CP1 section 7. A
  genesis-synced follower then returns 0 with the genesis hash.
- **n42-26** (v1.3.1 `1e35881`; run verbatim in tr1):

      n42-node node --chain genesis-testnet-1144.json --datadir <dir>/reth --disable-discovery \
        --addr <ip> --port <p2p-el> --max-inbound-peers 0 --max-outbound-peers 0 \
        --http --http.addr 127.0.0.1 --http.port <rpc> --authrpc.addr 127.0.0.1 --authrpc.port <auth> \
        --ipcdisable --color never

  with `N42_VALIDATOR_KEY=@<bls.hex>` (or `N42_KEYSTORE_PATH` + `N42_KEYSTORE_PASSWORD`), `N42_P2P_KEY=@<p2p.hex>`,
  `N42_TRUSTED_PEERS=<multiaddrs>`, `N42_DATA_DIR=<consensus>`, `N42_CONSENSUS_PORT=<p2p>` (the port the others dial,
  K4; it must differ from reth's `--port <p2p-el>`: the consensus layer opens its own TCP listener there and
  the two collide), `N42_ENABLE_MDNS=0`,
  `N42_ENABLE_DHT=0`, `N42_CONSENSUS_VOTE_FLOOR=0`, `N42_NO_AUTO_CONNECT=1`, `N42_MEM_LOG_SECS=60` (section 5);
  `N42_ADMIN_TOKEN` is not set (refused on P1). Secrets only in the `@file` form, never inline hex.
  `--engine.persistence-threshold 0` is required (the binary refuses any other value). S10 lists the allowed set.
  Since `1e35881` a Profile-1 validator with no key exits 1 ("no validator key configured on a Profile-1
  genesis"); `N42_FOLLOWER_MODE=1` is the non-voting node. C2's index check stays as a second guard.
  `N42_STARHUB_PORT` (mobile QUIC, default 9443) listens on `N42_LISTEN_IP` (default 0.0.0.0): set it per host
  or firewall it. Without `--authrpc.jwtsecret` reth writes `<dir>/reth/jwt.hex` itself; S4's chmod applies.

gov5 (v1.3.1c `9d2c521a`; run verbatim in tr1): `n42 --chain private --profile n42 --data.dir <d> --engine.miner
--engine.etherbase <address>` plus the p2p and http flags above (`--p2p.local-ip/--p2p.host-ip <host ip>` and
`--p2p.min-sync-peers 0` are harmless and keep the advertised address right; `--p2p.identify-private` is for
the localhost proxy rounds only); a fresh datadir needs `--consensus.vote-floor` on the first start only. The
etherbase is the validator address of the genesis set (gov5 finds its BLS key file by it, lower-case in the
file name). Start gov5 with **no `N42_*` variables** in its environment except S10's two: on a host shared with
n42-26 the operator's shell may carry them, and gov5 Profile 1 refuses only a fixed list of them (AM44 is a
denylist at the pin), so S10 checks the rest. A WARN
"Failed to auto-unlock etherbase in dev mode" at every start is harmless.
The faucet service's key goes in by `--dev.txgen.key-file <path>`, not on the command line.

**Transaction pool caps (rehearsal mxcut2, 2026-12-03).** Under a 23,904-transaction burst the rs execution layer
answered `txpool is full` (JSON-RPC `-32003`) 416 times: reth's default is 10,000 transactions per subpool
(pending, queued) and 16 per sender, and each rs member also takes the other clients' transactions through the
validator's gossip hand-off. The rs start command above therefore sets the pending and queued counts to 50,000 and
16 → 64 slots per sender (the round-2 mixed round runs with these). The faucet service and any public RPC client
must treat `-32003` as retry-later, not as a refused transaction; a rejected nonce leaves that sender's later
nonces queued until it is resent.

### Phase C: cutover (needs the owner's go)

Precondition: every row of 2.1 passes.

C1. **T0 - 30 min: freeze the old chain's inputs, without stopping it.** Record its genesis sha256, each
    member's binary and commit, and the head (number, hash, state root). Take a reflink or copy backup of every
    member's datadir, including the consensus journal directory.
C2. **T0 to T0 + 20 s: start the five new members, in index order 0, 1, 2, 3, 4.** All five within one base
    timeout (24 s). The matrix rounds started their members at T0 + 0-10 s; a start before T0 was not run, so
    do not start early. Check S6 for each member first. Per member, before the next:
  - the log shows the genesis hash of G4;
  - the log shows the floor: rs `vote floor 0`, gov5 and n42-26 their AM43 floor line;
  - the member runs its own key: rs refuses to start on a key that is not validator <i> of the set; for n42-26
    the start log names its genesis-set index or BLS public key (a random-key joiner names none: stop it);
  - rs: no `WARN: --bls-key` line;
  - S10 and S11 print nothing for each of the member's processes;
  - no `journal missing, no floor source, abstaining` line (that means the floor was not passed: stop, add it,
    start again);
  - at least one peer connected.
  The order does not matter for safety. It is fixed so a failing member is found at once.
C3. **T0 + 1 min: first blocks.** Every member leads in turn (`leaderTenure` 1). If no block by T0 + 2 min, check C2's lines on every member before anything else.
C3b. **Abort rule (N = 5 min, decided 2026-12-01).** If the five members have not committed a block by T0 + 5 min, or a
    pre-T0 check (S8, S9) is still failing at T0 - 10 min, stop: stop all five new members by their own pids (S7),
    keep their datadirs and logs for analysis, confirm the pids are gone and the ports free. The old chain is
    untouched (it ran throughout), so nothing is rolled back. Do not repair a single member and keep waiting: a
    start that missed its first views is exactly the case S6 and section 4 cover. Report to n42-58, then relaunch
    by C3c.
C3c. **Relaunch rule.** Choose one of two ways, and say which in the report:
  - **New genesis timestamp (preferred).** Cut a new file with a new T0 (G2-G5, repeating G4). The timestamp
    gives a new genesis hash, and every H2-v4 signature binds `chainId ‖ genesisHash` (E10), so nothing signed
    in the aborted attempt is valid on the new chain. Keys therefore need **no floor beyond 0** (S3). Start
    from fresh execution-layer and consensus datadirs (S2). Never reuse the aborted attempt's datadirs: first
    make the analysis copy and verify it (file count and checksums against the source); only then may they be
    removed, and removing them on the real hosts is the operator's step under the owner's data rule, never an
    automated one. Repeat S1-S9 for the new file.
  - **Same genesis file.** Only if the file is not changed. The aborted members may have signed on this very
    genesis hash, so section 4 applies: a member that keeps its consensus datadir restarts from its journal with
    no floor setting; a member whose datadir is lost or may have been copied gets floor = fleet view + 2, read
    from a live member (floor 0 is wrong here). With nothing committed and no view known, take the highest
    view in any member's log and add 2.
C4. **T0 to T0 + 30 min: gate.** The closing-matrix checks:
  - headers and block hashes equal on all five RPCs;
  - every member has led (miner == leader(header.view)), 0 leader-match refusals;
  - under a light load from the faucet (a few tx/s), txhash and receipts equal on all five;
  - no AM36/AM39/AM41 refusal lines.
  - no execution-divergence line (C8).
  On a failure: stop the five new members, keep their datadirs for analysis, and go back to phase G or S. The
  old chain is untouched.
C5. **After the gate: open the new chain.** Start the follower (S, gov5 non-validator), point the public RPC at it,
    start the faucet service with the faucet key (K5), start the new explorer (section 3), and announce the chain id, the
    RPC and the explorer.
C6. **Freeze the old chain.** Stop the old chain's validators (all of them; the order does not matter, because the
    chain stops committing when the second one stops). Keep one old node running as a read-only archive (no
    validator attached, peers closed) with its explorer pointed at it. Record the final head. Do not delete
    the old datadirs or the C1 backups.
C7. Remove the vote-floor setting from every new member's start command (rs `--consensus.vote-floor`, gov5
    `--consensus.vote-floor`, n42-26 `N42_CONSENSUS_VOTE_FLOOR`), so the next start reads the floor from the
    journal only. Section 4 says why. At the next start, check that each member restored from its journal (the
    lines below are from the tr1 rehearsal, a SIGTERM restart at view 163). Every restart uses the same start
    command as C2 (rs: `h2_validator … --chain <genesis> … --bls-key-file …`) minus the floor, and S10/S11 run
    after it. No `abstaining` line should appear:
  - rs: `restored view=163 (persisted entry)`, `resuming at view 163 (last voted 162)`, then
    `vote floor set ... floor=0` (the persisted floor, not an operator one);
  - gov5: `recovering persisted state` (committedQC and lock 162), then `HotStuff service started` at view 163. There is
    no floor line;
  - n42-26: `recovered consensus state from snapshot view=163 locked_qc_view=162 ...`, then
    `AM43: effective vote floor 0 (journal vote clocks only) journal=Present(VoteLogRecord { last_voted_view: 162, ... })`.
C8. **Watch item, from T0 on: execution divergence (n42-90, 2026-12-01).** A member that executed block N with a
    different result from the one header N+1 carries (state root, receipts root, logs bloom, gas used, requests
    hash) refuses N+1. The pinned binaries name the field and the values but not the proposer, so until the pins
    carry the common line of the includability draft (`docs/P1_INCLUDABILITY_DRAFT.md`, backstop section), grep
    every member's log, at least every 10 minutes and at once on a stall:
  - gov5: `deferred execution: header` and `deferred check FAILED`;
  - n42-26: `REJECTING block: its deferred execution fields`;
  - rs: `execution layer rejected a block` (h2_validator) whose `reason` contains `deferred execution: header carries`
    (the reason is the EL's text; the same line with another reason is a different refusal and is triaged
    separately); the EL logs the same text.

  Join the hits on the block hash. Read the block's `miner` (the coinbase) from any RPC and map it to a member and its
  client through the K2 reward-address table. Any hit is an incident: report it to the coordinator at once with
  the block number and hash, the field, both values, the proposer's member and client, and which members refused,
  and keep every member's datadir and logs. Do not restart or wipe a member to clear it (section 4; a split where
  both sides have voted is an operational incident, not something a restart repairs).

**Downtime:** none for users. The old chain runs until C6, the new one is open from C5.

**Rollback:**
- Before C6: stop the new members. The old chain was never stopped.
- After C6: restart the old validators on their old binaries from their datadirs (stopped, not wiped). Use the
  C1 backup only if a datadir is damaged. Transactions sent to the new chain are not carried back.

**What users lose:** history, balances, nonces and contracts are on the old chain only (frozen archive). On the
new chain block numbers start at 0, and the chain id changes, so EIP-155 transactions signed for the old id are
invalid and contracts that stored the old chain id or a domain separator (EIP-712) must be redeployed.

### 2.1 Risk: QMDB restart once twig 0 is full (blocks the cutover)

Found by gov5 (2026-11-30): a gov5 P1 node cannot restart after a clean SIGTERM once QMDB twig 0 is full
(`qmdb: twig metadata inconsistent (stored root does not match leafRoot+bits)`), on all four nodes and on
`8a6f44d9` too. The trigger was a genesis with 2,762 alloc accounts, run to height 13 and stopped. Every v1.3
mixed round used an 8-account genesis and was never stopped after a twig filled, so the matrix did not see it.
The testnet genesis has the standard alloc, but its twig 0 fills within minutes of load, and any restart after
that hits the same path.

**Cause and fix (gov5 main `82a4bba1`).** gov5's genesis seed sealed twig 0 without writing its leaf blob;
a later per-block FlushTo then deleted dead rows the blob was assumed to hold. Only twigs sealed at genesis
were affected, by SIGTERM and SIGKILL alike; block-sealed twigs (case B) were not (checked at unit level). No
committed stateRoot ever differed (gov5's preserved nodes agree on heights 0..13). The gov5 binary in 1.1 moves
to `82a4bba1` (sha pending its build record).

**Migration.** A gov5 datadir that already lost twig-0 rows cannot be repaired in place: re-initialise it
(`n42 init` on the genesis) or re-sync it from peers. On the fresh regenesis no such datadir exists; the rule
applies to any node initialised with a pre-`82a4bba1` binary before the cutover (rehearsal nodes included).

**n42-rs.** Same hashing spec as gov5 (leaf, node, leafRoot over 2,048 slots with dead leaves kept and empty
slots zero, bitsRoot `0x03`, twigRoot, zero-padded fold), and no equivalent of the blob assumption: rs keeps
every entry record on disk (genesis included, through the same entry-file path as blocks) and rebuilds each
twig's leafRoot from them on restart; eviction frees memory only, and the off-by-default compaction writes and
fsyncs the per-slot hashes before it punches a record. Read from the code; the qr round is the test.

**No cutover until:**
- each client passes (A) a genesis with >= 2,762 alloc accounts, five members, run to height >= 20, all stopped
  with SIGTERM, restarted, >= 20 more commits; and (B) the 8-account genesis plus load until QMDB holds more than
  2,048 entries, then the same stop and restart; both also with SIGKILL; block hash and stateRoot equal at every
  height;
- then a mixed restart round passes on an A-type genesis (>= 2,762 alloc): legs C/J/K, a clean-SIGTERM restart
  of the whole fleet, and a live case-B leg (load until twig 0 fills during the round, then stop and restart).

| Client | A (SIGTERM / SIGKILL) | B (SIGTERM / SIGKILL) |
|---|---|---|
| n42-rs | running (round qr) | running (round qr) |
| gov5 | FAIL on `8a6f44d9`/`91f054ad`; fixed in main `82a4bba1`, retest pending | fix covers it (unit level only) |
| n42-26 | | |
| Mixed K legs, A-type genesis | | |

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

## 4. Operator rules: the vote floor (AM43)

On this regenesis every member starts from a fresh datadir, so every member needs the operator floor, and the
floor is 0 (S3). Two rules on top of the general one below:

- **Pass the floor on the first start only (C7).** With a journal, the floor never lowers it, so leaving the
  setting in place looks harmless. But if a member's consensus datadir is later lost, a start command that still
  carries floor 0 lets that key vote again in views it already voted in. Without the setting, the member
  abstains (Timeouts only) until an operator gives it a floor >= the view it may have voted in.
- **A member that loses its consensus datadir after the start** gets a floor >= the highest view it may have
  voted in: take the highest current view F read from at least n − f = 4 live members (the quorum size; log or RPC. The proof needs
  2f + 1 = 3 at n = 5, f = 1; 4 is the margin) and use
  **VAT(F) + 1** (below). The closing round's step 3 ran the tenure-1 form of this, F + 2, for all three clients
  (`docs/MIXED_PRODUCTION_STATUS.md`, mxclose2).
- **A key that may have signed outside its journal** gets the same floor (VAT(F) + 1; and at least VAT(L) + 1 when
  the last view L that key signed in is known from its stopped process's log), even when its own
  datadir is intact: the journal binds only what this process signed. The tr1 rehearsal (2026-11-30) hit it: a
  copy of gov5 member 0's datadir, started to check C7, stayed up because the kill reached its `setsid` wrapper
  and not the node. With the member's key it sent Timeouts in views 163 and 212 (re-broadcast in each; it passed
  the views between by catch-up and TCs without signing, and sent no vote or proposal), which the original's
  journal (last voted 162) did not hold. The copy also held the member's RPC/p2p ports, so the original's
  restart (tr1b, 14:55) recovered its journal and then died with `bind: address already in use`: S6's port
  check catches exactly this. The original was restarted with floor 214 in tr1c (below). Hence S6 and S7.
- **C7 proof, the tr1c rehearsal (2026-11-30, chain 1144, the 1.1 binaries).** All five members of the tr1
  fleet were stopped (SIGTERM) and restarted from their own datadirs, with no floor setting anywhere except gov5
  member 0 (floor 214, the case above). rs 1/2 restored view 212 from the journal (`restored view=212 (persisted
  entry)`, persisted floor 0); n42-26 3/4 and gov5 0 logged their journal restore lines (C7). There were no
  `abstaining` lines. All five RPCs answered; heights 205 -> 288 (83 commits after the restart); headers 0..288
  equal on all five (hash, stateRoot, miner), 25,258 transactions; 0 panic, refusal, twig-metadata or ERROR lines
  on rs. Earlier, tr1 (same fleet) checked G4's hash on all three clients, 0600 key files, a gzip JSON-RPC
  request, 159 commits from a first start at floor 0, and a SIGTERM restart of rs and n42-26 from the journal.

- **A restarted gov5 member may miss its first led view.** gov5's miner starts its block worker only after
  the first downloader-finished event plus a fixed 5 s sleep, and drops a build trigger that arrives before
  then. A gov5 member that leads a view within about 5 s of its start sends no proposal in it, and the fleet
  loses that one view to a timeout (base timeout, 24 s); the next leader proceeds on the TC. No safety
  effect. Seen once in mxv131 (view 430, 3 s after the K-gov5 restart); the fix (start the worker at once
  under HotStuff and replay an early trigger) is on gov5's v1.4 queue. Restarting gov5 members one at a time
  keeps the cost at one view each.

- **The floor arithmetic depends on the genesis's rotation (v1.4 amendment, n42-58 2026-12-01).** On Profile 1 a
  timeout certificate of view t moves the fleet to VAT(t) = ViewAfterTimeout(t, leaderTenure, epochLength), the
  start of the next leader-tenure window (clamped to the next epoch boundary), not to t + 1. The hand floors are
  therefore: **VAT(F) + 1** for a member that lost its datadir (F = highest current view from >= n − f = 4 members),
  **VAT(L) + 1** when the key's last signed view L is known, **VAT(q + 1)** for a CP1 start, where q is the highest
  verified certificate view in the bundle (a view, not a block number); take the maximum of those that apply.
  - **This testnet's genesis: `leaderTenure` 1, `epochLength` 10800**, so VAT(t) = t + 1 and every floor is the
    familiar + 2. Worked: fleet view F = 41,000 gives floor 41,002; a CP1 start with q = 41,000 (highest verified view) gives 41,002.
  - **A tenure-8 genesis (the replay round: `leaderTenure` 8, `epochLength` 200)**: F = 41,000 gives VAT(41,000)
    + 1 = 41,009 (VAT(41,000) = 41,008, the next window start); the old F + 2 = 41,002 would be too low. Never use
    + 2 on a genesis whose `leaderTenure` is above 1. Compute VAT with the client's own function
    (rs `LeaderSelector::view_after_timeout`, gov5 `ViewAfterTimeout`, n42-26 `view_after_tc`); the three agree
    on the sync-standard 10.4 vectors and the v1.4 vector file's tables.

### 4.1 The general rule (all chains)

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

**Run the profile-1 memory defaults: set no memory variable.** A P1 genesis turns them on by itself
(`profile1_memory`); never set `N42_P1_MEMORY=0` on the testnet. This section is n42-rs's (round mem-rs8);
gov5 and n42-26 add their own rows if they have knobs.

mem-rs8 (2026-11-30 01:25-09:29 EST, four rs members on one P1 genesis, 7 h of load at 30 tx/s with a new
account every 10th tx, then 30 min of explorer-style RPC reads, 30 min idle; headers 0..3593 equal on all
four; report `devnet/mem-rs8/report.txt`). Slopes are least squares over the last 4 h of load:

| Member | Configuration | EL RssAnon | EL jemalloc allocated | Validator RssAnon | Verdict |
|---|---|---|---|---|---|
| m0, m1 | release (the 1.1 binary), P1 defaults | 8.7, 9.3 MiB/h | 0.8, 0.9 MiB/h (r2 0.10-0.14: flat) | 0.7-0.8 MiB/h | no leak in the live heap |
| m3 | profiling build, P1 defaults | 8.6 MiB/h | 0.7 MiB/h (r2 0.06) | 1.2 MiB/h | as m0/m1; heap diff +17 MiB in 4 h |
| m2 | profiling build, `N42_P1_MEMORY=0` (the pre-P1 sizes) | 74 MiB/h | 70 MiB/h | 1.0 MiB/h | grows: RocksDB memtables +265 MiB (475 MiB at the end, budget 4 GiB) and heap-mode QMDB entries +58 MiB |

- With the P1 defaults the live heap is flat. RSS still rises about 9 MiB/h: pages the allocator keeps, not
  live objects. The report's automatic rule marked m3 "LEAK" on its largest heap-diff site (+7 MiB in 4 h:
  receipt logs cloned in the engine tree's in-memory blocks); with the jemalloc total flat, that is churn
  within a bounded structure, not a leak. The other sites are Prometheus summaries (+12 MiB, logarithmic in
  range) and the 128 MiB memtable.
- Without the P1 defaults the execution layer grows 70 MiB/h until RocksDB's 4 GiB memtable budget fills,
  plus the QMDB entry index growing with state.
- Explorer reads raise the EL by about 250 MiB (RPC caches, 64 MiB each for blocks and receipts under P1), and
  it stays about 130 MiB above the pre-explorer level when idle. A cache fill, not a leak.
- Levels after 7 h with the explorer: EL RSS 0.75-1.1 GB, validator 51-60 MB. Per rs member, plan at least
  4 GB of memory for the EL and the validator together, and watch RssAnon: above 2 GB, take a heap profile.
- mem-rs8 ran 7 h. A testnet runs for weeks, so the operator sheet keeps a weekly RSS check (F-4).

**gov5:** no memory knobs. No CLI flag sets a cache or memory size, and S10 allows no other `N42_*` env.
The only levers are Go's own `GOMEMLIMIT` / `GOGC`; leave them unset unless an operator needs a hard cap.
Steady-state memory of a P1 validator (gov5 9d2c521a, measured 2026-11-30 on the 14.7M-block replay data): about
1.1-1.9 GB anonymous per node; the rest of RSS is the MDBX file mapping, which the kernel can reclaim. Source: the
gov5-only 4-node continuation, 202 commits, hash and stateRoot equal on 14,700,556..14,700,763, 0 panics.

**n42-26 (node `1e35881`):** no memory knobs required; the defaults are what tr1 and mxv131 ran.
- Recommended on the testnet: `N42_MEM_LOG_SECS=60`, which logs an `N42_MEM rss_mib=...` line every 60 s so
  operators see RSS.
- `N42_LOW_MEMORY=1` is a dev / multi-node-test knob. It cuts the tx pool about 20x (100k txs / 200 MiB per
  subpool down to 5k / 10 MiB). Do not set it on a validator.
- Measured RSS from the `N42_MEM` lines: tr1 median 305, max 367 MiB; mxv131 median 406/431, max 527/535 MiB.
  Expect 300-550 MiB at testnet load. RSS grows slowly with state (QMDB live entries, undo) and with pool fill;
  a full 100k-tx pool alone adds about 0.5 GiB. Plan 2 GiB per validator.

---

## 6. Open items

For the owner. On 2026-11-30 the owner delegated the open owner decisions to n42-58 ("等我决定的你来仔细评估决定");
the decisions below are n42-58's under that delegation.

| # | Item | Decision / default |
|---|---|---|
| O-1 | Hosts: which host and operator runs each index of 1.2, and the follower. The old chain's inventory for C1: its genesis, its members, and which node stays as the archive | none; needed before phase K |
| O-2 | T0 | **Rule (n42-58, 2026-11-30):** a working day at least 3 days after O-1 is delivered (phase K needs the keys >= 2 days before T0), not overlapping any performance window; n42-rs proposes the exact T0 when O-1 lands, n42-58 confirms |
| O-3 | Chain id and layout | **DECIDED 2026-11-30:** chain id 1144 and the layout of 1.2 (gov5 0, rs 1-2, n42-26 3-4); public RPC and the explorer on a non-validator gov5 follower. The only cross-client-tested shape |
| O-4 | Faucet address (the owner holds its key) | **DONE 2026-11-30: `0x8383C37A00b81614090c595d9E7E45801178d4b8`** (K5) |
| O-5 | How long the old chain's archive (node + explorer) stays up | **DECIDED 2026-11-30:** at least 90 days after the cutover, then reviewed; deleting it needs a separate explicit decision |
| O-7 | Cutover go | **Conditional GO (2026-11-30).** Proceeds when O-1 is delivered, this runbook's cleanup is merged, every operator has finished phase K, and every pre-T0 check passes; a failed check stops it and goes back to n42-58 |
| O-8 | v1.4 | **Not part of this cutover.** The testnet launches on the v1.3.1 trio (1.1). v1.4 (adopted 2026-11-30 at `docs/v14-spec-draft` `20dc9b60f`, conditional on gov5's vector re-check) comes later as an upgrade, after its own mixed round |

For the clients:

| # | Item | Who |
|---|---|---|
| O-6 | Production start flags and key tools | done (gov5 and n42-26, phases K and S); gov5's binary is `9d2c521a` = sha256 `981a96aee8d9ec321ce2cc2caf92a715082965774f8ff1233de03395007d6379`, built from a clean tree at that commit (gov5's build record `bprep/gov5-v131c-build.txt`; table 1.1) |
| F-1 | DONE 2026-11-30. Section 5: n42-rs (mem-rs8), n42-26 (no knobs required, 300-550 MiB measured), gov5 (no knobs; 1.1-1.9 GB anonymous per node on 14.7M blocks, the rest MDBX mapping) | - |
| F-2 | DONE, merged into main (`h2_validator --bls-key-file`, mode/owner refusal, `--bls-key` warns; bkf1 PASS; tr1/tr1c ran it) | n42-rs |
| F-5 | DONE: n42-26 PR #89 (`fix/secret-file-perms`) merged as `546e08ea6`, inside the pinned `1e35881`: refuses `N42_VALIDATOR_KEY=@`, `N42_P2P_KEY=@` and `N42_KEYSTORE_PATH` files unless regular, mode & 077 == 0 and owned by the node's uid (exit 1, "chmod 600"); `N42_KEYSTORE_PASSWORD` takes `@<path>`; inline env secrets log a WARN | n42-26 |
| F-3 | Pin a tested Blockscout 9.x image tag (section 3) | explorer operator |
| F-4 | Weekly RSS check of every member (section 5) | operators |

---

## Appendix A. Legacy mode: the v1.3 builds on an old genesis (option (b), not taken)

Kept for the record. This is the analysis the owner decided on; nothing in it applies to the runbook above.

### A.0 Assumption: which genesis the testnet runs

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
proves nothing about the live node. If the testnet is chain 94, A.1.4 adds blockers that the
other candidates do not have.

**Owner input needed (O-1):** the live genesis file (sha256), its chain id, and which client
binaries run each member today.

---

### A.1 What a v1.3 build does on an OLD genesis (no `n42Profile`, no AM39 digest)

Short answer for all three clients: **no client refuses an old genesis. Each runs its pre-P1
("legacy") mode.** Every P1 check in all three clients is guarded by "the genesis declares
`n42Profile`". There is no switch that turns P1 on at a later block or time (A.1.5). The
exceptions are a few consensus-safety rules that are not tied to P1 (AM43 abstention in rs and
gov5, E7a in all three, the AM35 journal). A.1.6 has the table, and section 4 the operator
rule that comes from it.

#### A.1.1 n42-rs (main 36b3e67c8)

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

#### A.1.2 gov5 (main 8a6f44d9)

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

#### A.1.3 n42-26 (ef7b0fc)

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

#### A.1.4 Does a mixed v1.3 fleet stay consensus-compatible on an OLD genesis?

**Not established, and not tested in v1.3.** Every v1.3 matrix round (mxa1-3r, mxd1-2, C leg,
closing AM37) ran on P1 geneses. What the code shows:

- **Signing domain.**
  - gov5 uses H2-v4 only if `InteropV4 || P1` (`internal/node/node.go:2010-2020`); otherwise legacy
    `SigningMessage(view, hash)` (`internal/consensus/hotstuff/interop_v4.go:91-101`).
  - rs follows the same split (A.1.1).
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

#### A.1.5 Activating P1 at a future height or time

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

#### A.1.6 Legacy-mode rule table (v1.3 binaries on an old hotstuff genesis)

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

## Appendix B. Options considered (decided 2026-11-30: (a1) + (c2))

Every option has the same first step: **freeze the inputs.**
- Record the live genesis (sha256), each member's binary and commit, and the head (number, hash,
  state root).
- Take a reflink or copy backup of every member's datadir, including the consensus journal
  directory.

#### (a) Regenesis on an AM39 Profile-1 genesis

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

#### (b) Keep the old chain, run the v1.3 binaries in non-P1 (legacy) mode

**Steps:**
1. Settle O-1: which genesis is live, and which client each member runs.
2. Run the settling test of A.1.4 on a local copy of the live genesis, with each client in the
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
- AM43 differs between clients in legacy mode (A.1.6).

**Rollback:** swap the binaries back, member by member. Datadir caveat: unverified that a datadir
written by v1.3 opens again in v1.2. A v1.3 rs journal may already carry a vote-floor file and the
extended record, and a v1.3 n42-26 `vote_log.bin` has been zero-extended in place. Keep the
pre-upgrade backup.

#### (c) Other options

- **(c1) Fork-time activation of P1:** not supported by any client (A.1.5). It needs new code
  and a standard amendment, estimated at 2-4 weeks per client. Not viable for this upgrade.
- **(c2) Dual run.**
  - Launch the new P1 chain (option a) next to the old one.
  - Keep the old chain running (or frozen) on its current binaries as a read-only archive with its
    explorer.
  - Announce the cutover and retire the old chain after N weeks.
  - Downtime: none. Cost: two fleets and two explorers for the overlap.
  - This is option (a) plus a soft landing, and it removes (a)'s rollback urgency.

#### Recommendation (the drafter's, for the owner to decide)

**(a1) + (c2): a fresh Profile-1 regenesis with an AM39 genesis, and the old chain kept as a frozen
archive with its explorer for a fixed window.** Reasons:
- The standard's premise (owner, 2026-11-23) is that every native chain so far is a testnet and all
  restart from one new genesis.
- v1.3 is proven only on P1 geneses.
- Legacy mode is untested across clients, and on chain 94 it has known divergences (EOF, block-number
  forks).
- (a2) adds a new, untested tool on the state path; take it only if specific balances or contracts
  must survive. In that case, carry a reviewed list rather than the whole state.
- Option (b) is the fallback only if a regenesis is unacceptable, and only after the A.1.4
  mixed round passes.
