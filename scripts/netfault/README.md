# netfault: userspace TCP fault proxy for mixed devnets

Network faults between devnet members without root (no `tc`/netem): every member dials its
peers through a proxy that owns one listening port per directed member pair and can delay,
stall, reset, blackhole, partition and rate-limit each direction of each pair, live or on a
timeline. Python 3 asyncio, standard library only.

```bash
scripts/netfault/selftest.sh                      # two-member toy, every fault measured; exit 0 = pass
python3 scripts/netfault/netfault.py ports --config cfg.json    # port map, checked against ss -ltn
python3 scripts/netfault/netfault.py peers --config cfg.json    # each member's static peer arguments
python3 scripts/netfault/netfault.py run --config cfg.json --log-dir <round>/netfault
python3 scripts/netfault/netfault.py ctl <round>/netfault/ctl.sock '{"link":"0->3","action":"delay","ms":200}'
python3 scripts/netfault/netfault.py ctl <round>/netfault/ctl.sock '{"cmd":"timeline","file":"scripts/netfault/rounds/am38-hidden-lock.json","leg":"R"}'
python3 scripts/netfault/netfault.py bypass-check --config cfg.json --log-dir <round>/netfault
```

## Topology and ports

Member i's peer list names `P(i, j)` for each other member j; the proxy forwards `P(i, j)` to
j's real p2p port. libp2p authenticates the peer inside the Noise handshake, so the relay is
transparent (the multiaddr's `/p2p/<peer id>` stays j's).

`P(i, j) = port_base + port_stride * i + j`, defaults `port_base` 26600, `port_stride` 10
(member ids 0-9), so a five-member set uses 26601-26643. 26000-27999 was free on this host on
2026-11-29 and is clear of the live rounds' 20140-20144, 20340-20344, 21140+ and 30700-30710.
`ports` prints the map and fails if any proxy port is already listening. The self-test uses
base 26800 (proxy 26801-26821, toy members 26890-26892; member 2 is configured but never dialled).

Config (`cfg.json`):

```json
{"port_base": 26600, "port_stride": 10, "listen_host": "127.0.0.1",
 "log_dir": "/data/.../round/netfault", "counter_interval_s": 10,
 "members": [
  {"id": 0, "client": "gov5",   "host": "127.0.0.1", "p2p_port": 20140, "peer_id": "16Uiu2..."},
  {"id": 1, "client": "rs",     "host": "127.0.0.1", "p2p_port": 20141, "peer_id": "16Uiu2..."}]}
```

`peers` turns it into `--p2p.no-discovery --p2p.peer <addr>...` (gov5), `--peer <addr>...` (rs
`h2_validator`) and `N42_TRUSTED_PEERS=<addr>,...` (n42-26).

## Faults

A fault belongs to a directed link `i->j`, meaning the bytes that flow from i to j, on every
connection between i and j whoever dialled it: the connection i made through `P(i, j)` carries
`i->j` and `j->i` bytes, and so does the one j made through `P(j, i)`.

| action | params | meaning |
|---|---|---|
| `delay` | `ms`, `jitter_ms`, `dist` uniform/normal | per chunk; release times stay monotone, so bytes are never reordered (a sample that would overtake the previous chunk waits for it) |
| `stall` | `duration_s`, `every_s` | hold and resume: one window from now, or one `duration_s` window every `every_s` |
| `reset` | `p`, `interval_s` | every interval each live connection of the pair is reset (RST) with probability p; no interval = once, now |
| `blackhole` (`partition_oneway`) | `mode` hold/drop | this direction stops, the reverse keeps flowing; hold buffers (released in order on heal), drop discards (the connection is reset on heal, its stream being corrupt) |
| `partition` | `mode` (drop) | pair-level: both directions blackholed and new connections refused (accepted, then reset at once) |
| `bandwidth` | `bytes_per_s` | token bucket per direction, shared by the pair's connections; 0 clears |
| `heal` | `reset` | removes rules (below); held bytes are released and connections that lost bytes reset once no rule keeps the link in that state; `reset: true` resets the pair's connections too |
| `note` | `note` | a marker in `events.tsv` |

**Loss.** TCP cannot lose bytes without corrupting the stream above it, and libp2p's Noise
framing would reject a gap anyway. "Loss" here therefore means what a lossy path does to a TCP
connection as the application sees it: stalls (retransmission timeouts; `stall`) and dead
connections (`reset`, or `blackhole` drop followed by a reset on heal). Neither reorders nor
corrupts bytes.

Links: `i->j`, `i<->j`, `*`, `i->*`, `*->j`, and comma-separated lists. Faults compose (a link
can be delayed and rate-limited at once).

### Rules: what a heal undoes

Faults are rule-scoped. Every `delay`, `stall`, `bandwidth`, `blackhole`, `partition` and periodic
`reset` (`interval_s` > 0) creates a rule over the links its spec expands to; the reply and the
`events.tsv` params carry its id (`"rule": n`), and `status` lists the active rules. A one-shot
`reset` and `note` create none.

A link's effective state is the fold of the active rules covering it, oldest first:

- `blackhole`/`partition`: drop if any covering rule drops, else hold if any holds. New
  connections are refused while a `partition` rule covers either direction of the pair. A
  blackhole beats every other fault on the link (delay, stall and bandwidth only apply to bytes
  that are let through).
- `delay`, `bandwidth`, `stall`, periodic `reset`: the newest covering rule of that kind wins,
  exactly as the single per-link state used to be overwritten (a later `bytes_per_s: 0` or `ms: 0`
  rule therefore switches the kind off until that rule is healed too).

`heal <spec>` removes every rule whose link set lies entirely inside the spec's links. A rule that
reaches beyond the spec is kept whole: after `4->*` hold and `*->2` hold, `heal *->2` removes only
the `*->2` rule and 4->2 stays held by `4->*` (round mxc2 released member 4's proposal to 2
because the old per-link state was simply cleared). Only on a link of the spec that no removed rule
covered does the heal cut that link out of the rules covering it, so a targeted `heal 1->0` still
clears 1->0 out of a `1->*` rule (the reply lists those under `narrowed`). `heal *` removes
everything. A link is clean only when no rule covers it; held bytes are released only when its
effective state stops being hold, and a connection that lost bytes to a drop is reset as soon as
its link stops dropping (when a drop rule is healed under a remaining hold rule, the link turns
hold and the connection is reset at once, since its stream is already corrupt).

Timelines without overlapping rules behave exactly as before: every event of
`audit-notes/devnet/mxc2/am38-c.json` and of `rounds/am38-hidden-lock.json` yields the same
per-link state under both versions.

Ways to change faults:
- control socket (`<log-dir>/ctl.sock`, one JSON object per line, one JSON reply):
  `{"link":..., "action":..., ...}`, `{"cmd":"status"}`, `{"cmd":"timeline","file":...,"leg":...}`,
  `{"cmd":"stop_timeline"}`, `{"cmd":"reload"}`, `{"cmd":"counters"}`; `netfault.py ctl` sends one;
- timeline file: `{"events":[{"t": <s from start>, "link": ..., "action": ..., ...}]}`, or
  `{"legs": {"<name>": {"events": [...]}}}`; started with `run --timeline f [--leg x]` or the
  `timeline` command (t = 0 is the moment the command arrives, so a runner can anchor it on a
  chain event);
- `run --faults-file f` + `SIGHUP`: f is the desired state (a list of actions); a reload heals
  everything and applies the list.

## Logs

`events.tsv`: `wall unix t_rel t_timeline source link action params`, one line per fault
transition (source `timeline`, `ctl`, `reload`, `fault`), connection open/close/refusal/reset
(`conn`), and detected bypass (`bypass`). `counters.tsv`: per directed link every
`counter_interval_s` (10 s): total and interval bytes, queued (held) bytes, dropped bytes,
open connections, resets, active faults.

## Bypass: identify can route around the proxy

libp2p identify tells every peer the other side's listen addresses, i.e. the real p2p ports. If a
client then dials a learned address, that connection skips the proxy and its faults. The proxy
detects it (`bypass-check`, and a scan every 10 s in `run` that logs `BYPASS`: an established
connection to a member's real port from any process but the proxy), but cannot prevent it.
Findings, from the code on 2026-11-29:

**n42-rs** (`crates/n42/h2-net`). No Kademlia, no mDNS; the fleet redial (`redial_fleet`) dials
only the static `--peer` addresses (`DialOpts::addresses`, behaviour addresses not added).
But identify (libp2p-identify 0.48) keeps a 100-entry cache of the addresses peers announce and
offers them for any dial by peer id, and libp2p-request-response 0.30 dials a disconnected peer
by peer id with `extend_addresses_through_behaviour`: a vote, block fetch or range request to a
peer whose connection is gone dials its real port. rs also announces its own real port to
everyone. Mitigation (this branch): `N42_H2_IDENTIFY_PRIVATE=1` on every rs member
(`with_hide_listen_addrs(true)`, `with_cache_size(0)`): it announces nothing and remembers
nothing, so only the static addresses exist on either side.

**gov5** (`internal/p2p`, go-libp2p 0.50). discv5 is off with `--p2p.no-discovery`, and static
peers come from `--p2p.peer`. But go-libp2p's identify stores every announced listen address in
the peerstore (loopback ones too when the connection is on loopback), and both
`ensurePeerConnections`' `host.Connect` and any `NewStream` to a disconnected peer dial every
peerstore address, so a reconnect can go to the real port. go-yamux also closes a session whose
keepalive ping (every 30 s) is unanswered for 10 s, so a hold, blackhole, stall or delay over
10 s on a gov5 connection ends in a redial. gov5 announces its own real port. No flag hides or
ignores identify addresses today; `--p2p.allowlist`/`--p2p.denylist` filter by CIDR, not port.
Mitigation: (a) every OTHER member hides its listen addresses (then gov5's peerstore holds only
the static proxy addresses), and (b) a gov5 change, e.g. an option that installs
`libp2p.AddrsFactory(func([]ma.Multiaddr) []ma.Multiaddr { return nil })` so identify announces
nothing. Until then, keep faults on gov5 links under 10 s or accept that a `BYPASS` line voids
the leg.

**n42-26** (`crates/n42-network`). Kademlia and mDNS are off unless `N42_ENABLE_DHT=1` /
`N42_ENABLE_MDNS=1` (leave both unset); static peers come from `N42_TRUSTED_PEERS`. But when an
n42-26 peer's identify names a validator index (`n42/1.0.0/v<i>`) with the expected peer id,
`handle_identify_event` re-registers that peer for reconnection with its ANNOUNCED listen
addresses, replacing the static ones, so after a disconnect n42-26 redials another n42-26 member
on its real port. Its identify cache (default 100) also feeds request-response dials to
disconnected peers, as in rs, and it announces its real port. No knob today. Mitigation: a
change equivalent to rs's (`with_hide_listen_addrs(true)`, `with_cache_size(0)`): with every
n42-26 member announcing nothing, `register_peer` gets an empty list and keeps the static
address (`ReconnectionManager::register_peer` only replaces non-empty lists).

The rule that closes it for everybody: every member announces no listen address. Until gov5 and
n42-26 have that, a round is bypass-free only if the faults never cut a connection long enough
for a client to redial a peer whose real port it has learned: rust-libp2p (rs, n42-26) sends no
yamux keepalive, so its connections survive any blackhole; gov5's die after about 10 s of
silence. Unprivileged network namespaces (which would make the bypass impossible) are blocked
on this host (`kernel.apparmor_restrict_unprivileged_userns = 1`).

### Running members behind the proxy, per client

**gov5** (feat/p2p-identify-private ae88fd28; on gov5 main after A1-dep):
- Start every gov5 node with `--p2p.identify-private --p2p.no-discovery`.
- Give exactly one `--p2p.peer /ip4/<proxy-ip>/tcp/<proxy port for that peer>/p2p/<peer-id>` per peer ID. gov5
  takes the union of all `--p2p.peer` entries for one ID, so list only the proxy address.
- Never put a peer's real listen port in any node's arguments. Real ports appear only as the proxy's upstreams.
- Use no bootstrap ENRs: they carry real IPs and ports. A plain multiaddr in `--p2p.bootstrap-node` is ignored
  anyway.
- What the option does:
  - The node announces no listen or observed addresses in identify, identify-push or the signed peer record.
  - The peerstore keeps only configured addresses (permanent TTL) and drops learned ones (identify, dial hints,
    gossipsub PX). discv5 is off.
  - Redials after a yamux keepalive close go through the proxy; a gov5 test checks this with a TCP forwarder.
  - Unconfigured inbound peers can still connect, but they are never dialled back.

**n42-rs**: set `N42_H2_IDENTIFY_PRIVATE=1`, and point every static peer (`--peer`, `P1_EXTRA_PEERS`) at the proxy
address.

**n42-26**: pending its announce-no-listen-address knob (requested 2026-11-29). Until it lands, a leg with an n42-26
member can be bypassed; `BYPASS` lines in `events.tsv` void it.

## Why Python

Devnet traffic is a few messages per 8 s (or 250 ms) slot with blocks under a few MB. The
self-test measures the proxy's own cost on this host (pinned to CPUs 32-63): see the numbers
below. They are well inside the 1 ms per hop and 64 MB/s needed, and Python needs no build, no
crate and no shared target directory.

Measured by `selftest.sh` on 2026-11-29 (23/23 checks, pinned to CPUs 32-63; 28/28 on 2026-11-30
on CPUs 0-31 with the rule cases below):

| what | configured | measured |
|---|---|---|
| proxy cost per hop, small frames | - | p50 0.008 ms, p99 0.013 ms (RTT 0.016 direct, 0.032 proxied); one-way under concurrent load 0.07-0.12 ms |
| throughput | >= 64 MiB/s | 2,542 MiB/s one way; 1,118 + 1,116 MiB/s both ways at once |
| delay | 50 ms | median 50.6 (50.4-51.7); reverse direction 0.09 |
| jitter uniform | 50 +- 20 ms | mean 49.5, sd 12.3 (expected 11.5), range 31.3-70.5, 0 reordered |
| jitter normal | 50 ms, sd 10 | mean 50.5, sd 9.4, 0 reordered |
| stall one shot | 1.0 s | largest gap 1.001 s, 250/250 frames, reverse gap 0.01 s |
| stall windows | 0.25 s every 1 s | 3 windows of 0.259 s |
| reset | p 1 every 0.5 s / p 0.5 every 0.2 s for 4 s | RST after 0.506 s / 10 resets (expected 10) |
| one-way partition, hold | 0->1 for 1 s | 0 frames forward in the window, 47 reverse (0.09 ms); 125/125 delivered in order on heal |
| one-way partition, drop | 0->1 | 0 forward, 20/20 reverse, RST on heal, new connection clean |
| full partition | 0<->1 | 0 both ways, new connections refused both ways, RST on heal, new ones work |
| bandwidth | 4,000,000 B/s | 3,995,610 B/s; reverse 0.07 ms |
| timeline / SIGHUP reload | delay at 0.3 s, heal at 1.0 s / 20 ms | logged at 0.301 / 1.001 s, 30.7 ms in the window / 20.3 ms |
| overlapping rules | hold `1->*`, hold `*->0`, heal `*->0` | 1->0 stays held (0 frames) until `heal 1->*`, then 80/80 in order, intact |
| direction vs dialler | hold `1->0` | stops member 1's bytes on the connection 0 dialled and on the one 1 dialled; 0->1 flows |
| no empty writes | hold + heal, plain and under bandwidth + delay | 1,484,984/1,484,984 bytes, sha256 equal, no zero-byte recv before EOF, 0 empty proxy writes |
| drop under overlap | drop `0->*` + hold `*->1` | heal `*->1`: still dropped, no reset; heal `0->*`: RST, new connection clean |

## Rounds

`rounds/am38-hidden-lock.{json,md}`: the AM38 D1 gate (hidden lock, then heal).
