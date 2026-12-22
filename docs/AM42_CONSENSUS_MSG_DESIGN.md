# AM42 transport in n42-rs: `/rpc/consensus_msg/1/ssz_snappy` (design note)

Status: design, 2026-12-08. Spec: `docs/MIXED_PRODUCTION_STANDARD.md`, "AM42 transport" (option (i), decided
2026-11-29), and ruling A of 2026-12-06 (the duplicate-cache gap). n42-rs implements first; gov5 and n42-26 follow.
The chain-94 pin (c603986c0) is not touched by this work.

## Problem

An AM42 re-broadcast is byte-identical, so the gossip duplicate caches hold it back (n42-rs 30 s, gov5 36-96 s,
n42-26 about 72 s). A late joiner that must collect the others' Timeouts can wait up to about 96 s for its TC.
n42-rs today falls back to its own `/n42/vote/1` (`DuplicateTimeout` in `h2-node/src/service.rs`), which no other
client speaks.

## Wire (h2-net, new module `consensus_msg.rs`)

- `CONSENSUS_MSG_PROTOCOL = "/rpc/consensus_msg/1/ssz_snappy"`.
- Request: one v4 envelope, byte for byte as published on the consensus topic, framed as the status request is:
  an unsigned-varint uncompressed length, then the snappy framed stream. Lengths above the v4 decoder's bound
  (G5, `h2-wire`) are refused before decompressing.
- Response: one byte, then the stream closes: `0` taken or ignored, `1` invalid, `2` rate-limited.
- Codec: `request_response` with the existing status framing helpers. New `TransportEvent::ConsensusMsgRequest
  { peer, bytes, channel }`, and `Transport::send_consensus_msg(peer, bytes)`. Outbound results come back as an event
  only for logging and metrics.

## Receiver

The answer must be the same for given bytes on both paths, so both paths share one decoder and one AM36 verdict.
The order is fixed (n42-52's ruling of 2026-12-08, after gov5's review):

1. Rate limit, before any validation: key `(transport peer id, message type, view)`, window `base_eff / 2`, the
   Profile-1 effective base timeout (AM45) halved, derived from the live `base_eff` and never a constant (6 s on
   chain 94, where `base_eff` = 12 s). Type and view are read from the envelope header without checking anything
   else. If a key repeats within the window, the answer is `2` and the bytes are dropped. The entry is recorded
   before decoding, so a request that then fails decode or the signature check still consumes the peer's budget.
   The key is the libp2p peer that sent the request, not the envelope's sender index, so one peer cannot use up
   another member's slot. Entries older than the window are pruned whenever a view advances and when the table is
   full. Each peer holds at most 16 live keys; the table's backstop is derived from the connection limits (see
   "After the independent review").
2. Decode and run the AM36 validator (`validate.rs`), the same verdict as gossip: Reject gives `1`; Ignore gives
   `0` and still hands the message on, as gossip does (AM34 item 6); Accept gives `0`.
3. Verify the sender's BLS signature (ruling 1 below). A failure gives `1`. In n42-rs the pairing runs on the
   blocking pool, never on the service event loop and never while the engine is borrowed; the loop takes the
   result back before the engine step. Steps 1 and 2 (and their budget accounting) run on the loop first. At most
   32 checks are in flight (a semaphore; the blocking pool is shared with the body fills a follower's vote waits
   on): a request that finds no slot free is answered `2`, its budget entry stays recorded, and nothing is
   spawned (fifth review pass, 2026-12-08).
4. Check and fill the delivered-to-engine set (amended 2026-12-08 after the review of gov5's implementation; ruled
   by n42-52): the gov5 message id (`message_id::gov5_message_id_parts`) of the envelope. A Timeout already handed
   to the engine (by gossip or an earlier request) answers `0` and is not handed again. This set is separate from
   gossip's duplicate handling and never suppresses gossip forwarding. An entry lives `base_eff / 2` (the rate
   limit's window, from the live timer), not `SEEN_MESSAGES_TTL`: the engine may discard the copy it was handed (a
   future view outside its buffer, or the node catching up), and the engine API does not report cheaply whether
   it kept or buffered a Timeout, so n42-rs chose the TTL over filling the set from the engine's outcome (fifth
   review pass, 2026-12-08). The next re-send, one `base_eff` later, is handed to the engine again, which is
   AM42's target case.
5. Hand the message to the engine. Nothing received here is republished on gossip.

Delivery over rpc never suppresses gossip forwarding. The sender sends over rpc before the gossip publish, so a
shared seen-set would make every directly connected peer drop the first gossip copy as seen: that copy would never
be forwarded or appear in IHAVE, and members two hops away would never get the message. The first gossip copy of
a Timeout rpc already delivered goes through normal AM36 validation and gets its normal verdict (Accept means
forwarded); it is only not handed to the engine a second time. In n42-rs the gossip verdict is reported by the
transport before the service sees the message, from state the rpc path never touches.

One peer id carries one validator's messages (no relay): a sentry layout, where one peer forwards several members'
Timeouts, is out of scope for v1 (n42-52, 2026-12-08).

## Sender

- Re-broadcast (AM42 item 2): at each `base_eff` re-send while the view has no TC, the node publishes on gossip as
  today and ALSO sends the same envelope over `consensus_msg` to every connected peer. With n ≤ 7 this is at most 6
  small streams every 12 s. The item-1 entry announce after a restart goes the same way.
- The item-6 stale-Timeout answer goes over `consensus_msg` to the asking member's peer when it is known, else to
  every connected peer. This replaces the `DuplicateTimeout` fallback.
- A failure is ignored. A peer that answers `UnsupportedProtocols` is marked and skipped until it reconnects. For
  such peers that are n42-rs members on an older pin, the existing `/n42/vote/1` fallback stays during the
  roll-out, then is removed in a later step.
- Votes and proposals are not sent this way (the spec limits the sender to AM42 re-broadcasts).

## Vector V13 and tests

- `crates/n42/h2-consensus/testdata/profile1/AM42/consensus_msg.json`, written by a generator beside it with chain
  94's domain. It holds a v4 Timeout envelope, its framed request bytes, and the results for: valid `0`, corrupted
  signature `1`, a same-view repeat from the same peer at +5 s `2`, a same-view repeat at +12 s `0`, and a corrupted
  signature followed by the valid message from the same peer at +1 s `2`.
- Unit tests:
  - codec round trip;
  - the over-bound length refused before decompression;
  - the rate-limit windows and the cap;
  - gossip/rpc parity on the same bytes (delivered-to-engine set, gossip forwarding untouched).
- service_loop test: a restarted member collects its TC from three re-senders whose gossip repeats are held by the
  duplicate cache. The TC must arrive within one `base_eff` (stall cell (ii) shape, OPEN_ISSUES).
- Devnet: the mx7702b stall cell re-run on the new rs build, n42-rs-only peers on the new path. Gate: head ->
  joined fleet view ≤ 1 s + RTT, and head -> first new block ≤ `baseTimeout` + slot.

## Commits (small, on `feat/am42-consensus-msg`)

1. This note and the V13 vector with its generator (docs/testdata).
2. h2-net: the codec and behaviour, the event, and the send call, with codec tests.
3. h2-node receiver: rate limit, delivered-to-engine set, validation, and answer, with parity tests.
4. h2-node sender: re-broadcast, announce, and the item-6 answer move to `consensus_msg`, keeping the
   `/n42/vote/1` fallback.
5. service_loop test, then a devnet leg, then a merge request with the exact sha.

## Rulings (n42-52, 2026-12-08)

1. The rpc path verifies the BLS signature before any state change (delivered set, rate-limit entry excepted, engine).
   V13's corrupted-signature case answers `1`.
2. An accepted rpc message is not re-forwarded on gossip: point to point; gossip stays the sender-driven fallback.

All three clients implement against the same vector file,
`crates/n42/h2-consensus/testdata/profile1/AM42/consensus_msg.json` (n42-rs repository).

## Changes after review (gov5, 2026-12-08)

Adopted by the coordinator and ruled by n42-52 on 2026-12-08. The sections above are written to match.

1. Superseded on 2026-12-08 (after the review of gov5's implementation; ruled by n42-52) by the delivered-to-engine
   set in the Receiver section: the gossip seen-set is no longer shared with the rpc path. The earlier text had the
   rpc path fill the gossip seen-set without consulting it, which suppressed forwarding of the first gossip copy.
2. The rate-limit window is `base_eff / 2`: the Profile-1 effective base timeout halved, 6 s on chain 94, not 12 s.
   The `base_eff` re-sends are exactly 12 s apart, so a 12 s window would refuse an honest re-send that arrives a
   few ms early. It is computed from the live `base_eff`, never a constant.
3. The rate-limit key is the transport (libp2p) peer id, not the envelope's sender index, so one peer cannot use
   up another member's slot.
4. (n42-52) The receiver order is fixed: rate limit by peer id, decode, BLS verify, delivered-set check and fill,
   engine. A
   request that fails decode or the signature check still consumes the peer's budget. V13 carries a case for it.
5. (n42-52) One peer id carries one validator's messages (no relay); a sentry layout is out of scope for v1.

## Implementation notes (n42-rs, 2026-12-08)

Where the code had to pick, it picked the conservative reading:

- The request body is the uncompressed v4 envelope (`h2_v4::encode_envelope`), the bytes the consensus topic
  carries before its raw-snappy block; the status framing compresses it once. The bound is the v4 decoder's
  (`h2_v4::MAX_ENVELOPE_LEN`, header plus 8 KiB, within G5), checked on the declared length.
- The rate-limit key's kind and view are read from fixed offsets (the kind byte after the 83-byte header, the
  view at the start of every H2 payload). Bytes too short to name them are answered `1` and leave no entry.
- An envelope of another chain's identity is answered `0` and dropped, as gossip ignores it (AM36 item 11).
- Only a Timeout reaches the engine: the sender carries nothing else, and the rpc path verifies only a Timeout's
  own signature (the engine still checks its HighQC and HighTC, which authenticate themselves). Any other kind
  that passes AM36 is answered `0` and dropped, with no state change.
- The delivered-set key is gov5's message id over the v4 topic name and the re-encoded envelope; a native-topic
  copy is re-wrapped with a zero changes hash, so both paths agree. The gossip side checks and fills it for
  Timeouts only, after the transport's verdict.
- The window is `pacemaker.timeout_duration(0) / 2`: the live interval the re-sends are paced by.
- Sender: a re-send is this node's own Timeout for the view of its previous one. A Timeout that was queued while
  the mesh was not ready counts as one when it is flushed and also goes over rpc (harmless, rate-limited).
  The `/n42/vote/1` fallback for a gossip duplicate now goes only to peers not yet known to answer
  `consensus_msg`. Like that fallback, the sender is not gated on Profile 1.
- V13 signs chain 94's H2-v4 domain with vector V1's test key 1. The standard library has no pairing, so the two
  signatures are constants in the generator; the Rust test re-signs both and refuses the file if either differs.

### After the independent review (2026-12-08)

- Parity means: for given envelope bytes, decode and the AM36 Reject verdict are the same on both paths. The rpc
  path also refuses a bad sender signature, as ruled, where gossip forwards it (AM36 checks no signature) and its
  engine refuses the Timeout but still raises the lock to its HighQC (AM38 item 1). So the rpc path does not apply
  that lock raise from a bad-signature Timeout; this costs liveness only, never safety. Tests:
  `a_bad_signature_timeout_is_refused_on_rpc_and_raises_the_lock_on_gossip`,
  `a_stale_view_timeout_reaches_the_engine_on_both_paths`.
- Rate limit per transport peer: at most `PER_PEER_KEYS` (16) live keys per window, nothing live evicted, so one
  peer's junk costs at most 16 decodes and BLS checks per window and never refuses another peer. When a peer
  disconnects its entries are kept until they expire, marked as a departed peer's, so a reconnect under the same
  peer id inherits its spent budget: a handshake costs this node under 1 ms, while a reset budget would buy 16 BLS
  checks (third review pass, 2026-12-08; this replaces dropping the entries on disconnect). The global cap is a
  backstop derived from the transport's limits: 16 x (max inbound + the fleet it dials) x 2 for churn, as gov5
  sizes it. When it is full, expired entries go first, then departed peers' entries, oldest departure first; a
  connected peer's entries are never evicted, so throwaway ids that connect, spend and leave cannot refuse a
  connected member.
- No view bound either way (re-review, 2026-12-08; the earlier lower-bound shortcut is removed). A stale message
  goes through the ruled order like any other: rate limit by peer, decode, AM36, BLS verify, delivered set,
  engine. Its BLS cost is bounded by the per-peer budget. This keeps parity (malformed bytes at a stale header
  view are answered `1`, as gossip rejects them) and keeps the item-6 trigger: a member's stale Timeout over rpc
  reaches the engine, which answers it with this node's own Timeout. A restarted joiner still takes Timeouts far
  above its own view.
- Sender: only an answer `0` marks a peer as taking the protocol (turning off its `/n42/vote/1` fallback); `1` and
  `2` do not. Three sends in a row without an answer (an observer, a stuck peer) skip the peer until it reconnects or
  4 x `base_eff` has passed, so a receiver that stalled while catching up is tried again.
- The engine still re-checks the signature of a Timeout the rpc path verified (one more pairing per accepted
  request, bounded by the rate limit). Skipping it needs a verified entry point into the engine's message path;
  left for later.
- A kind other than Timeout that passes AM36 on the rpc path is logged at debug when it is dropped.
- Review item 6, replaced by the amended rule (2026-12-08, after the review of gov5's implementation; ruled by
  n42-52): the rpc path no longer fills any set gossip consults for forwarding. The delivered-to-engine set only
  keeps either path from handing the engine the same Timeout twice; the gossip copy is validated and forwarded as
  usual. Tests: `an_rpc_delivery_then_gossip_is_accepted_for_forwarding_and_not_redelivered`,
  `a_gossip_delivery_then_rpc_is_answered_zero_and_not_redelivered` (h2-node) and
  `an_rpc_delivery_does_not_stop_gossip_reaching_two_hops_away` (h2-net: A - B - C in a line, C two hops from A).
