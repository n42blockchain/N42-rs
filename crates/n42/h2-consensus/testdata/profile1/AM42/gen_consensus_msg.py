#!/usr/bin/env python3
"""AM42 transport vector V13: `/rpc/consensus_msg/1/ssz_snappy`.

Python 3, standard library only. Writes consensus_msg.json next to this file.

Chain identity: chain 94 (`mainnet_qmdb_staggered`, genesis 0xa2d2ff5d...be99), the H2-v4 domain every chain-94
member signs in. Validators: the four TEST keys of vector V1 / V6 (`../gov5/V6/consensus_messages_v6_2.json`,
derived from a public test seed); they are not chain 94's keys and sign nothing outside tests.

The envelope is a Timeout of validator 1 with the genesis HighQC and no HighTC:

    wire     = kind(5) || u32le(len(payload)) || payload
    payload  = u64le(view) || u32le(len(qc)) || qc || u32le(sender) || u32le(96) || signature || u32le(0)
    qc       = u64le(0) || u32le(32) || 0^32 || u32le(0) || u32le(0)          (the genesis QC: no signers)
    envelope = "N42H2V4" || u64le(chainId) || genesisHash || changesHash(0^32) || u32le(len(wire)) || wire

The signature is BLS (POP DST `BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_`) over the H2-v4 timeout preimage

    "N42H2V4" || 0x04 || u64le(chainId) || genesisHash || u64le(view)

by validator 1's test key. BLS signing is deterministic; the standard library has no pairing, so the two signatures
below are constants, and the Rust test (`crates/n42/h2-net/tests/am42_v13_vector.rs`) re-signs both with the test key
and refuses the file if either differs. The corrupted signature is a valid G2 point: the same key's signature over
view + 1, so it decodes and fails only the verification.

The request is framed as the status request is: unsigned-varint(len(envelope)) || snappy framed stream. The varint
and the stream identifier chunk (ff 06 00 00 "sNaPpY") are fixed; the data chunk type is free. This generator writes
one uncompressed chunk (type 0x01, masked CRC-32C); gov5's and snap's writers emit a compressed one (type 0x00). A
conformant reader takes both, and a client compares a request by its decoded envelope, never by its framed bytes.

Results (AM42 transport, amended 2026-12-08, ruled by n42-52): receiver order rate limit by transport peer id ->
decode -> BLS verify -> delivered-set fill -> engine; window base_eff / 2 = 6000 ms on chain 94 (base_eff 12000,
AM45); a rate-limit entry is recorded before decoding, so a refused request still consumes the peer's budget; the
rpc path does not skip on the seen-cache.
"""
import json
import os
import struct

CHAIN_ID = 94
GENESIS_HASH = bytes.fromhex("a2d2ff5d814552bb9a113b68ad7ed2b824fbb52caed42dbe573068845b57be99")
VIEW = 14_701_401
SENDER = 1
BASE_EFF_MS = 12000  # AM45 effective base timeout on chain 94 (I = 8000, base = 6000)
WINDOW_MS = BASE_EFF_MS // 2

# Validator 1 of V1 / V6 (test key).
TEST_SECRET_KEY = "0x00b42e91fc8e7b8cdbdac78ba51bcd27e2eefa0b5f615d9f22e965b9dcc28944"
TEST_PUBLIC_KEY = "0xa98e40d77c8b997e9b7bede8a65904cda7657f3192bb71748ad0379089c51d03848f320f2e1bf04fc81829a757171c0d"

# sign(sk_1, preimage(VIEW)) and sign(sk_1, preimage(VIEW + 1)); checked by the Rust test.
SIGNATURE = "0xa800b403721be513e9518c25e9ffcbe85add8ee4aa92228c248caf5d3137b74006023f69970fb6e6f264cd804cdbb6bf0f469a9dedc0cd1184c53c88fda8178a5f37ca004a32c42fa58a3c94117025a2ff57796d8a85aee638701a394eb89f7f"
CORRUPTED_SIGNATURE = "0x920546af1334ef2828ed639c2e86f0f47d217e95c1479b0d267e427d620cc943cdb521e665b0d3e55cf5e1dab7c06cd10218b4866e235e245467ef082511c7fbb9f2878dfd9d15d42cbd3de9f714bb9f2a663b19f02d292e88ef934c2bd4d61c"


VERIFY_SLOTS = 32


def u32(x):
    return struct.pack("<I", x)


def u64(x):
    return struct.pack("<Q", x)


def lp(b):
    return u32(len(b)) + b


def preimage(view):
    return b"N42H2V4" + bytes([4]) + u64(CHAIN_ID) + GENESIS_HASH + u64(view)


def envelope(signature, sender=SENDER, view=VIEW):
    qc = u64(0) + lp(bytes(32)) + lp(b"") + lp(b"")
    payload = u64(view) + lp(qc) + u32(sender) + lp(signature) + lp(b"")
    wire = bytes([5]) + lp(payload)
    return b"N42H2V4" + u64(CHAIN_ID) + GENESIS_HASH + bytes(32) + lp(wire)


def crc32c(data):
    crc = 0xFFFFFFFF
    for byte in data:
        crc ^= byte
        for _ in range(8):
            crc = (crc >> 1) ^ (0x82F63B78 if crc & 1 else 0)
    return crc ^ 0xFFFFFFFF


def masked(crc):
    return ((((crc >> 15) | (crc << 17)) & 0xFFFFFFFF) + 0xA282EAD8) & 0xFFFFFFFF


def varint(x):
    out = bytearray()
    while x >= 0x80:
        out.append((x & 0x7F) | 0x80)
        x >>= 7
    out.append(x)
    return bytes(out)


def framed(data):
    assert len(data) <= 65536
    stream = b"\xff\x06\x00\x00sNaPpY"
    body = struct.pack("<I", masked(crc32c(data))) + data
    stream += bytes([0x01]) + struct.pack("<I", len(body))[:3] + body
    return varint(len(data)) + stream


def hx(b):
    return "0x" + b.hex()


def main():
    assert crc32c(b"123456789") == 0xE3069283  # the CRC-32C check value
    sig = bytes.fromhex(SIGNATURE[2:])
    bad = bytes.fromhex(CORRUPTED_SIGNATURE[2:])
    assert len(sig) == 96 and len(bad) == 96 and sig != bad
    good_env = envelope(sig)
    bad_env = envelope(bad)
    # Malformed: the valid envelope cut two bytes short, so the declared lengths no longer hold. The header still
    # names kind 5 and the view.
    cut_env = good_env[:-2]
    # Another kind, malformed: the truncated envelope with the kind byte of a Vote (2). The kind byte is the first
    # byte of the wire message, after the envelope's magic, chain id, genesis hash, changes hash and the wire
    # message's u32 length (offset 83).
    kind_at = len(b"N42H2V4") + 8 + 32 + 32 + 4
    assert cut_env[kind_at] == 5
    cut_vote_env = cut_env[:kind_at] + bytes([2]) + cut_env[kind_at + 1:]
    # Another kind, well-formed but for its voter index: a Vote (kind 2) for the zero hash by voter 0xFFFFFFFF.
    vote_payload = u64(VIEW) + lp(bytes(32)) + u32(0xFFFFFFFF) + lp(sig) + lp(b"")
    far_vote_env = b"N42H2V4" + u64(CHAIN_ID) + GENESIS_HASH + bytes(32) + lp(bytes([2]) + lp(vote_payload))
    # A certificate bitmap that is well-formed in itself (u16 LE count, then ceil(count / 8) bytes, no bit past the
    # count) but three signers wide: the wrong width for the set of this vector and for any set in use.
    narrow = struct.pack("<H", 3) + bytes([0x07])
    narrow_qc = u64(VIEW - 1) + lp(bytes(32)) + lp(sig) + lp(narrow)
    genesis_qc = u64(0) + lp(bytes(32)) + lp(b"") + lp(b"")
    # A Timeout whose HighQC has that bitmap: a check against the committee.
    narrow_timeout_env = (b"N42H2V4" + u64(CHAIN_ID) + GENESIS_HASH + bytes(32)
                          + lp(bytes([5]) + lp(u64(VIEW) + lp(narrow_qc) + u32(SENDER) + lp(sig) + lp(b""))))
    # A NewView (kind 6) whose TC has that bitmap: another kind, not judged.
    narrow_tc = u64(VIEW - 1) + lp(sig) + lp(narrow) + lp(genesis_qc)
    narrow_new_view_env = (b"N42H2V4" + u64(CHAIN_ID) + GENESIS_HASH + bytes(32)
                           + lp(bytes([6]) + lp(u64(VIEW) + lp(narrow_tc) + u32(SENDER) + lp(sig))))
    # Decodes; its sender index is outside a set of any size in use. A check against the committee.
    far_env = envelope(sig, 0xFFFFFFFF)
    # Decodes, fails a stateless AM36 check: no message may name view 2^64-1.
    max_env = envelope(sig, SENDER, 2**64 - 1)
    doc = {
        "vector": "V13",
        "standard": "N42 mixed production standard, AM42 transport (amended 2026-12-08 after gov5's review; ruled by n42-52)",
        "generator": "crates/n42/h2-consensus/testdata/profile1/AM42/gen_consensus_msg.py",
        "protocol": "/rpc/consensus_msg/1/ssz_snappy",
        "chainId": CHAIN_ID,
        "genesisHash": hx(GENESIS_HASH),
        "signatureDst": "BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_",
        "baseEffMs": BASE_EFF_MS,
        "windowMs": WINDOW_MS,
        "receiverOrder": ["rate limit by transport peer id", "decode and stateless AM36", "committee lookup for the Timeout's view", "signer index against that committee", "verify slot", "BLS verify", "delivered-set check and fill",
                          "engine"],
        "verifySlots": VERIFY_SLOTS,
        "verifySlotsNote": "at most 32 signature checks in flight; with no free slot the request is answered 2 and "
                           "its budget entry is consumed (amended 2026-12-08; ruled by n42-52). A step's "
                           "checksInFlight is how many checks are in flight when it arrives (0 when absent).",
        "results": {"0": "taken or ignored", "1": "invalid",
                    "2": "busy / not accepted now (rate limit, no verify slot, receiver not ready: loop or engine not started, or no committee for the view); the sender backs off and may retry"},
        "sender": {"index": SENDER, "blsPublicKey": TEST_PUBLIC_KEY, "blsSecretKey": TEST_SECRET_KEY,
                   "note": "vector V1/V6 test key, never a chain key"},
        "messages": {
            "timeout": {
                "kind": 5,
                "view": VIEW,
                "sender": SENDER,
                "highQc": "genesis (view 0, zero hash, no signers)",
                "signingPreimage": hx(preimage(VIEW)),
                "signature": SIGNATURE,
                "envelope": hx(good_env),
                "framedRequest": hx(framed(good_env)),
            },
            "timeout_corrupted_signature": {
                "kind": 5,
                "view": VIEW,
                "sender": SENDER,
                "signature": CORRUPTED_SIGNATURE,
                "signatureNote": "validator 1's signature over the preimage of view + 1: a valid point that does not verify",
                "envelope": hx(bad_env),
                "framedRequest": hx(framed(bad_env)),
            },
            "timeout_sender_out_of_range": {
                "kind": 5,
                "view": VIEW,
                "sender": 0xFFFFFFFF,
                "note": "decodes; the sender index is a check against the committee of the view (there is no "
                        "absolute sender bound): 2 without a committee, 1 against a known one",
                "envelope": hx(far_env),
                "framedRequest": hx(framed(far_env)),
            },
            "timeout_view_max": {
                "kind": 5,
                "view": 2**64 - 1,
                "sender": SENDER,
                "note": "decodes; names view 2^64-1, which no message may name (a stateless AM36 failure, result 1 "
                        "whatever the view)",
                "envelope": hx(max_env),
                "framedRequest": hx(framed(max_env)),
            },
            "timeout_high_qc_bitmap_wrong_width": {
                "kind": 5,
                "view": VIEW,
                "sender": SENDER,
                "highQc": "view VIEW - 1, zero hash, signer bitmap 0x030007 (three signers wide)",
                "note": "decodes; the bitmap width is a check against the committee's size: 1 with the committee "
                        "known, 2 without",
                "envelope": hx(narrow_timeout_env),
                "framedRequest": hx(framed(narrow_timeout_env)),
            },
            "new_view_tc_bitmap_wrong_width": {
                "kind": 6,
                "view": VIEW,
                "note": "a NewView that decodes; its TC's signer bitmap is 0x030007 (three signers wide). A bitmap "
                        "width is a check against a committee and is not judged for a kind this transport does "
                        "not carry: dropped with 0",
                "envelope": hx(narrow_new_view_env),
                "framedRequest": hx(framed(narrow_new_view_env)),
            },
            "vote_voter_out_of_range": {
                "kind": 2,
                "view": VIEW,
                "voter": 0xFFFFFFFF,
                "note": "a Vote that decodes and passes the stateless checks; its voter index is outside any set. "
                        "A signer index is a check against a committee and is not judged for a kind this "
                        "transport does not carry: dropped with 0",
                "envelope": hx(far_vote_env),
                "framedRequest": hx(framed(far_vote_env)),
            },
            "vote_truncated": {
                "kind": 2,
                "view": VIEW,
                "note": "timeout_truncated with the kind byte of a Vote: another kind, and it does not decode. The "
                        "rate limit, the decode and the stateless checks apply to every kind (result 1 here); only "
                        "a well-formed message of another kind is dropped with 0",
                "envelope": hx(cut_vote_env),
                "framedRequest": hx(framed(cut_vote_env)),
            },
            "timeout_truncated": {
                "kind": 5,
                "view": VIEW,
                "note": "the valid envelope without its last two bytes: it does not decode (a structural failure, "
                        "result 1 whatever the view)",
                "envelope": hx(cut_env),
                "framedRequest": hx(framed(cut_env)),
            },
        },
        "cases": [
            {"name": "valid", "steps": [{"atMs": 0, "peer": "A", "message": "timeout", "result": 0}]},
            {"name": "corrupted_signature",
             "steps": [{"atMs": 0, "peer": "A", "message": "timeout_corrupted_signature", "result": 1}]},
            {"name": "same_view_repeat_within_window",
             "steps": [{"atMs": 0, "peer": "A", "message": "timeout", "result": 0},
                       {"atMs": 5000, "peer": "A", "message": "timeout", "result": 2}]},
            {"name": "same_view_repeat_after_base_eff",
             "steps": [{"atMs": 0, "peer": "A", "message": "timeout", "result": 0},
                       {"atMs": 12000, "peer": "A", "message": "timeout", "result": 0}]},
            {"name": "refused_request_consumes_the_budget",
             "steps": [{"atMs": 0, "peer": "A", "message": "timeout_corrupted_signature", "result": 1},
                       {"atMs": 1000, "peer": "A", "message": "timeout", "result": 2}]},
            {"name": "another_peer_has_its_own_budget",
             "steps": [{"atMs": 0, "peer": "A", "message": "timeout", "result": 0},
                       {"atMs": 1000, "peer": "B", "message": "timeout", "result": 0}]},
            {"name": "no_free_verify_slot_consumes_the_budget",
             "steps": [{"atMs": 0, "peer": "A", "message": "timeout", "checksInFlight": VERIFY_SLOTS, "result": 2},
                       {"atMs": 1000, "peer": "A", "message": "timeout", "checksInFlight": 0, "result": 2},
                       {"atMs": WINDOW_MS + 1000, "peer": "A", "message": "timeout", "checksInFlight": 0, "result": 0}]},
            {"name": "receiver_not_ready",
             "note": "n42-52 ruling 2026-12-09: a receiver that cannot process the Timeout now answers 2: (i) its "
                     "consensus loop or engine is not started. A receiver that is catching up with a running loop "
                     "that can verify and use the Timeout answers 0 as before, not 2. The sender backs off and may "
                     "retry",
             "steps": [{"atMs": 0, "peer": "A", "message": "timeout", "receiverReady": False, "result": 2},
                       {"atMs": WINDOW_MS + 1000, "peer": "A", "message": "timeout", "receiverReady": True, "result": 0}]},
            {"name": "view_in_an_epoch_without_committee",
             "note": "n42-52 refined ruling 2026-12-09, (ii): the Timeout's view lies in an epoch whose committee the "
                     "receiver does not have -> 2, never 1. Result 1 may only be given after verification against "
                     "the committee that governs that view, because a sender may treat 1 as evidence about the "
                     "message. (On Profile 1 the set never changes, AM5, so this cannot arise there; the case "
                     "states the rule for a receiver whose set can change.)",
             "steps": [{"atMs": 0, "peer": "A", "message": "timeout", "committeeKnown": False, "result": 2}]},
            {"name": "malformed_request_for_a_view_without_committee",
             "note": "n42-52 ruling 2026-12-09, the order pinned for a ready receiver: rate limit by transport peer "
                     "id, envelope decode and the stateless AM36 checks (a failure -> 1), committee lookup for the "
                     "Timeout's view (absent -> 2), the checks against the committee, verify slot, BLS. A request "
                     "that does not decode or names view 2^64-1 gets 1 whatever the view. (Where a not-ready "
                     "receiver answers 2 is not pinned, and no case here combines malformed with not ready.)",
             "steps": [{"atMs": 0, "peer": "A", "message": "timeout_truncated", "committeeKnown": False, "result": 1},
                       {"atMs": 0, "peer": "B", "message": "timeout_view_max", "committeeKnown": False,
                        "result": 1}]},
            {"name": "malformed_message_of_another_kind",
             "note": "n42-52 ruling 2026-12-09: rate limit, decode and stateless checks apply to every kind",
             "steps": [{"atMs": 0, "peer": "A", "message": "vote_truncated", "result": 1}]},
            {"name": "well_formed_message_of_another_kind_is_dropped",
             "note": "n42-52 ruling 2026-12-09: only the committee-independent checks apply before the drop with 0; "
                     "an out-of-range signer index of another kind is not judged",
             "steps": [{"atMs": 0, "peer": "A", "message": "vote_voter_out_of_range", "result": 0},
                       {"atMs": 0, "peer": "B", "message": "new_view_tc_bitmap_wrong_width", "result": 0}]},
            {"name": "certificate_bitmap_width_is_a_committee_check",
             "note": "n42-52 ruling 2026-12-09: committee-independent checks are stateless (every kind, fail -> 1; "
                     "a signature length is one of them); committee-dependent checks come only after the committee "
                     "lookup and only for Timeouts. Answers for malformed requests that cannot occur between "
                     "conforming Profile-1 nodes are not pinned beyond the steps of this vector.",
             "steps": [{"atMs": 0, "peer": "A", "message": "timeout_high_qc_bitmap_wrong_width", "committeeKnown": True,
                        "result": 1}]},
            {"name": "sender_index_is_a_committee_check",
             "note": "n42-52 ruling 2026-12-09: a well-formed Timeout for a view without a known committee gets 2 "
                     "whatever its sender index, 0xFFFFFFFF included; against a known committee the same message "
                     "gets 1, also when no verify slot is free: the index check needs only the committee and comes "
                     "before the slot",
             "steps": [{"atMs": 0, "peer": "A", "message": "timeout_sender_out_of_range", "committeeKnown": False,
                        "result": 2},
                       {"atMs": 0, "peer": "B", "message": "timeout_sender_out_of_range", "committeeKnown": True,
                        "result": 1},
                       {"atMs": WINDOW_MS + 1000, "peer": "B", "message": "timeout_sender_out_of_range", "committeeKnown": True,
                        "checksInFlight": VERIFY_SLOTS, "result": 1}]},
            {"name": "unknown_committee_counts_as_one_request",
             "note": "the unknown-committee answer comes after the rate limit: the request records the peer's "
                     "budget entry like any other, so a repeat inside the window is refused by the limit even "
                     "though the committee is known by then",
             "steps": [{"atMs": 0, "peer": "A", "message": "timeout", "committeeKnown": False, "result": 2},
                       {"atMs": 1000, "peer": "A", "message": "timeout", "committeeKnown": True, "result": 2},
                       {"atMs": WINDOW_MS + 1000, "peer": "A", "message": "timeout", "committeeKnown": True, "result": 0}]},
        ],
        "framingNote": "framedRequest = varint(len(envelope)) || stream identifier || one data chunk. The varint and "
                       "the stream identifier are fixed; the chunk type is free: this file writes an uncompressed chunk "
                       "(0x01), gov5's and snap's writers a compressed one (0x00). A conformant reader takes both; "
                       "compare a request by its decoded envelope, not by its framed bytes.",
        "caseNotes": "Each case starts from an empty receiver at the timeout's view on chain 94's validator set "
                     "(the four V1 test keys). A repeat of a Timeout the engine already has answers 0 (it is not "
                     "handed to the engine again); the delivered set is not the gossip seen-cache.",
    }
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "consensus_msg.json")
    with open(path, "w") as f:
        json.dump(doc, f, indent=2, sort_keys=True)
        f.write("\n")


if __name__ == "__main__":
    main()
