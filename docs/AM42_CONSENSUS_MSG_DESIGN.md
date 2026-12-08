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

The answer must be the same for given bytes on both paths, so both paths share one function:

1. Rate limit, before any validation: key `(peer, message type, view)`, window `baseTimeout / 2` (12 s on the
   Profile-1 geneses). Type and view are read from the envelope header without checking the signature. If a key
   repeats within the window, the answer is `2` and the bytes are dropped. Entries older than the window are
   pruned whenever a view advances. The table is capped at 4096 entries; above the cap the answer is `2`.
2. Compute the gov5 message id (`message_id::gov5_message_id_parts`, consensus topic). A new seen-set, keyed by
   that id with `SEEN_MESSAGES_TTL`, is filled by BOTH the gossip path and this path. A hit answers `0`.
3. Decode and run the AM36 validator (`validate.rs`), the same verdict as gossip: Reject gives `1`; Ignore gives
   `0` and still hands the message to the engine, as gossip does (AM34 item 6); Accept gives `0` and hands it to
   the engine.
4. Nothing received here is republished on gossip.

The BLS signature is checked by the engine, not the transport (AM36 item 2), the same as gossip. Vector V13's
"corrupted signature gives 1" case therefore needs a validation step that checks the signature for a request on
this path. Plan: verify the signature before answering, for this path only. That is one pairing per request,
bounded by the rate limit. The gossip parity test then compares against the engine's verdict, not the transport's.
This difference from the gossip transport is open for confirmation (question 1 below).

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
  signature `1`, a same-view repeat within 12 s `2`, a same-view repeat after 12 s `0`.
- Unit tests:
  - codec round trip;
  - the over-bound length refused before decompression;
  - the rate-limit windows and the cap;
  - gossip/rpc parity on the same bytes (seen-set shared).
- service_loop test: a restarted member collects its TC from three re-senders whose gossip repeats are held by the
  duplicate cache. The TC must arrive within one `base_eff` (stall cell (ii) shape, OPEN_ISSUES).
- Devnet: the mx7702b stall cell re-run on the new rs build, n42-rs-only peers on the new path. Gate: head ->
  joined fleet view ≤ 1 s + RTT, and head -> first new block ≤ `baseTimeout` + slot.

## Commits (small, on `feat/am42-consensus-msg`)

1. This note and the V13 vector with its generator (docs/testdata).
2. h2-net: the codec and behaviour, the event, and the send call, with codec tests.
3. h2-node receiver: rate limit, shared seen-set, validation, and answer, with parity tests.
4. h2-node sender: re-broadcast, announce, and the item-6 answer move to `consensus_msg`, keeping the
   `/n42/vote/1` fallback.
5. service_loop test, then a devnet leg, then a merge request with the exact sha.

## Open questions for the coordinator

1. Signature check on this path only (above). The alternative is to answer `1` only for decode or AM36 failures and
   change V13's corrupted-signature case to `0`. Recommendation: verify, because otherwise a peer can push
   unverified bytes that cost nothing to send.
2. Should an accepted message also be forwarded on gossip? The spec says "never forwards ... beyond what AM36 already
   does". This design reads that as: not forwarded.
