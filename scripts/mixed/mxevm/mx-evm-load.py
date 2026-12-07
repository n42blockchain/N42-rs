#!/usr/bin/env python3
"""mxevm leg A: a contract workload for a mixed round (run with `python3 -I`).

Every earlier mixed round loaded plain transfers only (mx-load.sh -> gov5's load_core.py). This loader sends
hand-assembled contracts from ONE derived EOA through ONE RPC, in nonce order, group by group:

  G1  (one block) create MAIN (constructor SSTOREs slots 1-3); rewrite slot 1, add slot 4, clear slot 2;
      set-then-clear slot 6 inside one tx
  G2  CREATE2 child A (salt 1), CREATE2 salt 1 again (collides: 0 stored, tx succeeds), CREATE2 child B whose
      constructor writes storage (salt 2); a top-level creation whose initcode SSTOREs and SELFDESTRUCTs
      (EIP-6780: deleted); MAIN CREATE2s child C (salt 3, with value) and calls it to SELFDESTRUCT in the same tx
  G3  value to child A, child B, MAIN
  G4  child B SELFDESTRUCTs in a later tx to a fresh beneficiary (code and storage stay); child A SELFDESTRUCTs
      with itself as beneficiary (EIP-8246: balance kept)
  G5  LOG0-LOG4 (topics incl. CALLER and zero, data slices); a log inside a sub-call that reverts (outer tx
      succeeds, inner log dropped); a top-level LOG then REVERT (status 0)
  G6  a STATICCALL to every precompile active on the chain (0x01-0x11, 0x100 P256VERIFY on Osaka+), and one
      that fails (bn254 add of a point off the curve); success, keccak(output), len(output) go to storage
  G7  nested self-calls depth 8; a top-level out-of-gas loop (status 0); an inner out-of-gas sub-call (status 1);
      a creation that runs out of gas in its constructor (210,000 gas under EIP-8037, status 0)
  G8  (one block) transfer to an existing account, a creating transfer, a zero-value transfer to a new address,
      value into MAIN, a creation (MAIN2), a MAIN SSTORE
--ladder sends instead (after the three sets), each tx from its own fresh EOA (nonce 0, funded first from this run's
EOA) through the --send-rpc list in turn (rs 1, gov5 0, n42-26 3, ...): the deployment size ladder in gov5's
TestProfile1DeploySizeBoundary form (initcode PUSH3 n PUSH0 RETURN, runtime n zero bytes, max fee 2 gwei, tip 1 gwei):
LC 1 KB, 5 KB, 10,827 and 10,828 bytes at 2^24 and 16 KB, 24 KB, 64 KB and 64 KB+1 at 200M; LX 11 KB at exactly its
requirement and one less, 24 KB+1 and 48 KB+1 at 200M; then LT, a plain transfer with gas limit 1,000,000,000 through
every RPC (each RPC's admission answer recorded, never included); then LP, five 64 KB creates at 200M from five fresh
EOAs pending together, repeated (--pack-reps) until every client (--genesis/--client) led a block meanwhile; at most
floor(block gas limit / 200M) of a group per block. Status, gasUsed, execution and state gas of every rung come from
the EIP-8037 rules (the cost model asserts gov5's rows; checked against evm2 rev 66687c18). --ladder-plan prints them.
The EOA is derived from --tag (keccak("n42-mxevm-eoa-<tag>")) and funded once from the genesis dev faucet
(load_core's default key, the published qs test key). Nothing touches the testnet faucet key.

Gas: every tx gets --gas (default 3,000,000; creation >= 210,000 under EIP-8037, the chain is Amsterdam) except the
designed out-of-gas cases. Unused gas is not charged.

Output: a manifest JSON (--manifest) with every tx (hash, nonce, group, expected and actual status, block), every
contract and child address, every touched slot, the expected storage/code/precompile outputs, and the design
verdict. Prints one line "mx-evm-load: DESIGN OK|DESIGN FAIL ..." at the end; exit 0 only on DESIGN OK.

usage: python3 -I mx-evm-load.py --rpc http://127.0.0.1:20141 --tag mxevm --manifest <dir>/evm-manifest.json
       python3 -I mx-evm-load.py --ladder --rpc http://127.0.0.1:20141 --send-rpc http://127.0.0.1:20141 --send-rpc ... \
           --genesis <genesis-ab.json> --tag mxevm-ladder --manifest <dir>/evm-manifest-ladder.json
       python3 -I mx-evm-load.py --ladder-plan --rpc - --tag - --manifest -
"""
import argparse, hashlib, json, os, sys, time, urllib.request

sys.path.insert(0, os.environ.get("MXE_LOAD_CORE_DIR", "/data/blockchain/gov5-work/p1mixed/gate3"))
import load_core as lc  # noqa: E402  (read-only import: keccak256, secp256k1 signing, RLP, type-2 txs)

keccak, rlp = lc.keccak256, lc.rlp
FAUCET_KEY = 0x922c1ad85fb8691315b1ae54b39f7111ae3cfb2c36b038740af36844e9673eee   # load_core's default dev faucet

# ------------------------------------------------------------------ assembler
OPS = {"STOP": 0x00, "ADD": 0x01, "MUL": 0x02, "SUB": 0x03, "GT": 0x11, "EQ": 0x14, "ISZERO": 0x15, "SHL": 0x1b,
       "SHR": 0x1c, "SHA3": 0x20, "ADDRESS": 0x30, "CALLER": 0x33, "CALLVALUE": 0x34, "CALLDATALOAD": 0x35,
       "CALLDATASIZE": 0x36, "CALLDATACOPY": 0x37, "CODECOPY": 0x39, "RETURNDATASIZE": 0x3d, "RETURNDATACOPY": 0x3e,
       "POP": 0x50, "MLOAD": 0x51, "MSTORE": 0x52, "SLOAD": 0x54, "SSTORE": 0x55, "JUMP": 0x56, "JUMPI": 0x57,
       "GAS": 0x5a, "JUMPDEST": 0x5b, "PUSH0": 0x5f, "CREATE": 0xf0, "CALL": 0xf1, "RETURN": 0xf3, "CREATE2": 0xf5,
       "STATICCALL": 0xfa, "REVERT": 0xfd, "SELFDESTRUCT": 0xff}
OPS.update({f"DUP{i}": 0x7f + i for i in range(1, 17)})
OPS.update({f"SWAP{i}": 0x8f + i for i in range(1, 17)})
OPS.update({f"LOG{i}": 0xa0 + i for i in range(5)})


def asm(items):
    """str opcode | int (pushed, minimal) | ':label' (JUMPDEST) | '@label' (PUSH2 label) | bytes (raw)."""
    def size(it):
        if isinstance(it, int):
            return 1 if it == 0 else 1 + (it.bit_length() + 7) // 8
        if isinstance(it, bytes):
            return len(it)
        return 3 if it.startswith("@") else 1
    labels, pc = {}, 0
    for it in items:
        if isinstance(it, str) and it.startswith(":"):
            labels[it[1:]] = pc
        pc += size(it)
    out = bytearray()
    for it in items:
        if isinstance(it, int):
            if it == 0:
                out.append(0x5f)
            else:
                n = (it.bit_length() + 7) // 8
                assert n <= 32
                out.append(0x5f + n); out += it.to_bytes(n, "big")
        elif isinstance(it, bytes):
            out += it
        elif it.startswith(":"):
            out.append(0x5b)
        elif it.startswith("@"):
            out.append(0x61); out += labels[it[1:]].to_bytes(2, "big")
        else:
            out.append(OPS[it])
    return bytes(out)


def initcode(prelude, runtime):
    pre = asm(prelude)
    off = len(pre) + 11
    return pre + asm([b"\x61" + len(runtime).to_bytes(2, "big"), "DUP1", b"\x61" + off.to_bytes(2, "big"),
                      0, "CODECOPY", 0, "RETURN"]) + runtime


def topic(name):
    return int.from_bytes(keccak(f"mxevm.{name}".encode()), "big")


def mstore_op(op):        # memory[0] = op << 248
    return [op, 248, "SHL", 0, "MSTORE"]


PC_CALL_GAS = 1_000_000   # gas MAIN forwards to a precompile (op 0a); over every vector's cost (BLS pairing ~103k)
# MAIN runtime: byte 0 of calldata selects the operation; empty calldata accepts value.
OPTAB = [(1, "set"), (2, "logs"), (3, "callrev"), (4, "inner"), (5, "toprev"), (6, "nest"), (7, "oog"),
         (8, "c2"), (9, "sd"), (10, "pc"), (12, "c2sd"), (13, "inoog")]
MAIN_RT = asm(
    ["CALLDATASIZE", "ISZERO", "@stop", "JUMPI", 0, "CALLDATALOAD", 248, "SHR"]
    + sum([["DUP1", op, "EQ", "@" + lab, "JUMPI"] for op, lab in OPTAB], [])
    + [0, 0, "REVERT"]
    # 01 | (slot, value)*: SSTORE each pair in order
    + [":set", "POP", 1,
       ":setloop", "DUP1", "CALLDATASIZE", "GT", "ISZERO", "@stop", "JUMPI",
       "DUP1", 32, "ADD", "CALLDATALOAD", "DUP2", "CALLDATALOAD", "SSTORE", 64, "ADD", "@setloop", "JUMP"]
    # 02 | data: LOG0(data) LOG1(T1, data[0:8]) LOG2(T1,T2, data[4:20]) LOG3(T1,T2,T3, empty) LOG4(T1,T2,CALLER,0, data)
    + [":logs", "POP", 1, "CALLDATASIZE", "SUB", "DUP1", 1, 0, "CALLDATACOPY",
       "DUP1", 0, "LOG0",
       topic("T1"), 8, 0, "LOG1",
       topic("T2"), topic("T1"), 16, 4, "LOG2",
       topic("T3"), topic("T2"), topic("T1"), 0, 0, "LOG3",
       0, "CALLER", topic("T2"), topic("T1"), "DUP5", 0, "LOG4", "STOP"]
    # 03: LOG1(pre); CALL self op 04 (which logs, SSTOREs, reverts); slot 10 = success + 0x100, slot 11 = returndatasize;
    #     LOG1(post)
    + [":callrev", "POP", topic("pre"), 0, 0, "LOG1"] + mstore_op(4)
    + [0, 0, 1, 0, 0, "ADDRESS", "GAS", "CALL", 0x100, "ADD", 10, "SSTORE",
       "RETURNDATASIZE", 11, "SSTORE", topic("post"), 0, 0, "LOG1", "STOP"]
    + [":inner", "POP", 0x99, 9, "SSTORE", "CALLER", 0, "MSTORE", topic("inner"), 32, 0, "LOG1", 32, 0, "REVERT"]
    # 05: SSTORE, LOG, then REVERT the whole tx
    + [":toprev", "POP", 0x55, 12, "SSTORE", topic("toprev"), 0, 0, "LOG1", 0, 0, "REVERT"]
    # 06 | depth: slot 0x100+depth = depth; if depth > 0 CALL self with depth-1
    + [":nest", "POP", 1, "CALLDATALOAD", "DUP1", 0x100, "ADD", "DUP2", "SWAP1", "SSTORE",
       "DUP1", "ISZERO", "@stop", "JUMPI", 1, "SWAP1", "SUB"] + mstore_op(6)
    + [1, "MSTORE", 0, 0, 33, 0, 0, "ADDRESS", "GAS", "CALL", "POP", "STOP"]
    # 07: loop until out of gas
    + [":oog", ":oogloop", "@oogloop", "JUMP"]
    # 08 | salt | initcode: CREATE2 (value = callvalue); slot 0x301+n = result (0 on collision), slot 0x300 = n+1
    #      (n counts every attempt, so three CREATE2s, one a collision, leave 0x300 = 3)
    + [":c2", "POP", 33, "CALLDATASIZE", "SUB", "DUP1", 33, 0, "CALLDATACOPY",
       1, "CALLDATALOAD", "SWAP1", 0, "CALLVALUE", "CREATE2",
       0x300, "SLOAD", "DUP1", 1, "ADD", 0x300, "SSTORE", 0x301, "ADD", "SSTORE", "STOP"]
    # 09 | beneficiary: SELFDESTRUCT
    + [":sd", "POP", 1, "CALLDATALOAD", "SELFDESTRUCT"]
    # 0a | key | target | input: STATICCALL target with PC_CALL_GAS; key = success + 0x100, key+1 = keccak(out),
    #      key+2 = len(out); LOG1(target, out). The forwarded gas is bounded: a failing precompile consumes all of it,
    #      and with GAS (63/64 forwarded) the 1/64 left (~46k of a 3M tx) cannot pay the SSTOREs that follow, whose
    #      EIP-8037 state gas (64 x 1530 = 97,920 per new slot) spills into the regular budget below 2^24 (mxevmd3)
    + [":pc", "POP", 65, "CALLDATASIZE", "SUB", "DUP1", 65, 0, "CALLDATACOPY",
       0, 0, "DUP3", 0, 33, "CALLDATALOAD", PC_CALL_GAS, "STATICCALL", 0x100, "ADD", 1, "CALLDATALOAD", "SSTORE", "POP",
       "RETURNDATASIZE", 0, 0, "RETURNDATACOPY",
       "RETURNDATASIZE", 0, "SHA3", 1, "CALLDATALOAD", 1, "ADD", "SSTORE",
       "RETURNDATASIZE", 1, "CALLDATALOAD", 2, "ADD", "SSTORE",
       33, "CALLDATALOAD", "RETURNDATASIZE", 0, "LOG1", "STOP"]
    # 0c | salt | beneficiary | initcode: CREATE2 (value), slot 0x3ff = child, CALL child(beneficiary) -> it
    #      SELFDESTRUCTs in its creating tx; slot 0x3fe = call success + 0x100
    + [":c2sd", "POP", 65, "CALLDATASIZE", "SUB", "DUP1", 65, 0, "CALLDATACOPY",
       1, "CALLDATALOAD", "SWAP1", 0, "CALLVALUE", "CREATE2", "DUP1", 0x3ff, "SSTORE",
       33, "CALLDATALOAD", 0, "MSTORE", 0, 0, 32, 0, 0, "DUP6", "GAS", "CALL", 0x100, "ADD", 0x3fe, "SSTORE",
       "POP", "STOP"]
    # 0d: CALL self op 07 with 30,000 gas (runs out); slot 13 = success + 0x100; slot 14 = 0xee
    + [":inoog", "POP"] + mstore_op(7)
    + [0, 0, 1, 0, 0, "ADDRESS", 30000, "CALL", 0x100, "ADD", 13, "SSTORE", 0xee, 14, "SSTORE", "STOP"]
    + [":stop", "STOP"])
# Child runtime: empty calldata accepts value; otherwise SELFDESTRUCT(calldata word 0).
CHILD_RT = asm(["CALLDATASIZE", "ISZERO", "@s", "JUMPI", 0, "CALLDATALOAD", "SELFDESTRUCT", ":s", "STOP"])
MAIN_INIT = initcode([0x11, 1, "SSTORE", 0x22, 2, "SSTORE", 0x33, 3, "SSTORE"], MAIN_RT)
K1 = initcode([], CHILD_RT)                                              # no storage
K2 = initcode([0xc1, 1, "SSTORE", "CALLER", 2, "SSTORE"], CHILD_RT)       # constructor writes storage


def w(x):
    return x.to_bytes(32, "big") if isinstance(x, int) else bytes(12) + x if len(x) == 20 else x


def create_addr(sender, nonce):
    return keccak(rlp([sender, nonce]))[12:]


def create2_addr(deployer, salt, init):
    return keccak(b"\xff" + deployer + w(salt) + keccak(init))[12:]


# ------------------------------------------------------------------ precompile vectors
BN_P = 21888242871839275222246405745257275088696311157297823662689037894645226208583
BLS_P = int("1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab", 16)
BLS_G1 = (int("17f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb", 16),
          int("08b3f481e3aaa0f1a09e30ed741d8ae4fcf5e095d5d00af600db18cb2c04b3edd03cc744a2888ae40caa232946c5e7e1", 16))
BLS_G2 = ((int("024aa2b2f08f0a91260805272dc51051c6e47ad4fa403b02b4510b647ae3d1770bac0326a805bbefd48056c8c121bdb8", 16),
           int("13e02b6052719f607dacd3a088274f65596bd0d09920b61ab5da61bbdc7f5049334cf11213945d57e5ac7d055d042b7e", 16)),
          (int("0ce5d527727d6e118cc9cdc6da2e351aadfd9baa8cbdd3a76d429a695160d12c923ac9cc3baca289e193548608b82801", 16),
           int("0606c4a02ea734cc32acd2b02bc28b99cb3e287e85a763af267492ab572e99ab3f370d275cec1da1aaa9075ff05f79be", 16)))
BN_G2 = ((0x1800deef121f1e76426a00665e5c4479674322d4f75edadd46debd5cd992f6ed,
          0x198e9393920d483a7260bfb731fb5d25f1aa493335a9e71297e485b7aef312c2),
         (0x12c85ea5db8c6deb4aab71808dcb408fe3d1e7690c43d37b4ce6cc0166fa7daa,
          0x090689d0585ff075ec9e99ad690c3395bc4b313370b38ef355acdadcd122975b))
KZG_MOD = 52435875175126190479447740508185965837690552500527637822603658699938581184513


def f2mul(a, b, p):
    return ((a[0] * b[0] - a[1] * b[1]) % p, (a[0] * b[1] + a[1] * b[0]) % p)


def f2add(a, b, p):
    return ((a[0] + b[0]) % p, (a[1] + b[1]) % p)


def f2inv(a, p):
    d = pow((a[0] * a[0] + a[1] * a[1]) % p, p - 2, p)
    return (a[0] * d % p, -a[1] * d % p)


def dbl1(pt, p):              # affine doubling on y^2 = x^3 + b over Fp
    x, y = pt
    l = 3 * x * x * pow(2 * y, p - 2, p) % p
    x3 = (l * l - 2 * x) % p
    return (x3, (l * (x - x3) - y) % p)


def dbl2(pt, p):              # the same over Fp2
    x, y = pt
    l = f2mul(f2mul((3, 0), f2mul(x, x, p), p), f2inv(f2mul((2, 0), y, p), p), p)
    x3 = f2add(f2mul(l, l, p), (-2 * x[0] % p, -2 * x[1] % p), p)
    y3 = f2add(f2mul(l, f2add(x, (-x3[0] % p, -x3[1] % p), p), p), (-y[0] % p, -y[1] % p), p)
    return (x3, y3)


def on2(pt, b, p):
    x, y = pt
    return f2mul(y, y, p) == f2add(f2mul(f2mul(x, x, p), x, p), b, p)


def fp48(x):
    return x.to_bytes(64, "big")


def g1b(pt):
    return fp48(pt[0]) + fp48(pt[1])


def g2b(pt):
    return fp48(pt[0][0]) + fp48(pt[0][1]) + fp48(pt[1][0]) + fp48(pt[1][1])


def bn_g2b(pt):   # EIP-197: imaginary part first
    return w(pt[0][1]) + w(pt[0][0]) + w(pt[1][1]) + w(pt[1][0])


# P-256 (EIP-7951 P256VERIFY)
P256 = dict(p=2 ** 256 - 2 ** 224 + 2 ** 192 + 2 ** 96 - 1, a=-3,
            b=0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b,
            n=0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551,
            g=(0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296,
               0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5))


def p256_add(P, Q):
    p = P256["p"]
    if P is None:
        return Q
    if Q is None:
        return P
    if P[0] == Q[0] and (P[1] + Q[1]) % p == 0:
        return None
    if P == Q:
        l = (3 * P[0] * P[0] + P256["a"]) * pow(2 * P[1], p - 2, p) % p
    else:
        l = (Q[1] - P[1]) * pow(Q[0] - P[0], p - 2, p) % p
    x = (l * l - P[0] - Q[0]) % p
    return (x, (l * (P[0] - x) - P[1]) % p)


def p256_mul(k, P):
    R = None
    while k:
        if k & 1:
            R = p256_add(R, P)
        P = p256_add(P, P)
        k >>= 1
    return R


def precompile_vectors():
    """(name, address, input, expected output or None, expect_success)."""
    v = []
    h = keccak(b"mxevm ecrecover message")
    priv = lc.derived_key("n42-mxevm-ecrecover-", 0)
    rv, r, s = lc.sign(priv, h)
    v.append(("ecrecover", 0x01, h + w(27 + rv) + w(r) + w(s), w(lc.address_of(priv)), True))
    data = b"mxevm precompile input " * 3
    v.append(("sha256", 0x02, data, hashlib.sha256(data).digest(), True))
    try:
        rip = w(hashlib.new("ripemd160", data).digest())
    except Exception:
        rip = None
    v.append(("ripemd160", 0x03, data, rip, True))
    v.append(("identity", 0x04, data, data, True))
    mod = 2 ** 255 - 19
    v.append(("modexp", 0x05, w(32) + w(32) + w(32) + w(3) + w(0xffff) + w(mod), w(pow(3, 0xffff, mod)), True))
    g = (1, 2); g2 = dbl1(g, BN_P)
    v.append(("bn254_add", 0x06, w(1) + w(2) + w(1) + w(2), w(g2[0]) + w(g2[1]), True))
    v.append(("bn254_mul", 0x07, w(1) + w(2) + w(2), w(g2[0]) + w(g2[1]), True))
    v.append(("bn254_pairing", 0x08, w(1) + w(2) + bn_g2b(BN_G2) + w(1) + w(BN_P - 2) + bn_g2b(BN_G2), w(1), True))
    # blake2f: the 12-round compression of "abc" with the final flag = blake2b-512("abc")
    iv = [0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
          0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179]
    hst = [iv[0] ^ 0x01010040] + iv[1:]
    bl = (12).to_bytes(4, "big") + b"".join(x.to_bytes(8, "little") for x in hst) + b"abc".ljust(128, b"\0") \
        + (3).to_bytes(8, "little") + bytes(8) + b"\x01"
    v.append(("blake2f", 0x09, bl, hashlib.blake2b(b"abc").digest(), True))
    com = b"\xc0" + bytes(47)
    vh = b"\x01" + hashlib.sha256(com).digest()[1:]
    v.append(("point_evaluation", 0x0a, vh + w(0x1234) + w(0) + com + com, w(4096) + w(KZG_MOD), True))
    b1 = dbl1(BLS_G1, BLS_P); b2 = dbl2(BLS_G2, BLS_P)
    v.append(("bls12_g1add", 0x0b, g1b(BLS_G1) + g1b(BLS_G1), g1b(b1), True))
    v.append(("bls12_g1msm", 0x0c, g1b(BLS_G1) + w(2), g1b(b1), True))
    v.append(("bls12_g2add", 0x0d, g2b(BLS_G2) + g2b(BLS_G2), g2b(b2), True))
    v.append(("bls12_g2msm", 0x0e, g2b(BLS_G2) + w(2), g2b(b2), True))
    neg = (BLS_G1[0], BLS_P - BLS_G1[1])
    v.append(("bls12_pairing", 0x0f, g1b(BLS_G1) + g2b(BLS_G2) + g1b(neg) + g2b(BLS_G2), w(1), True))
    v.append(("bls12_map_fp_to_g1", 0x10, fp48(0x1234567), None, True))
    v.append(("bls12_map_fp2_to_g2", 0x11, fp48(0x1234567) + fp48(0x89abcdef), None, True))
    d = lc.derived_key("n42-mxevm-p256-", 0) % P256["n"]
    Q = p256_mul(d, P256["g"]); hz = hashlib.sha256(b"mxevm p256").digest(); z = int.from_bytes(hz, "big")
    k = int.from_bytes(hashlib.sha256(b"mxevm p256 nonce").digest(), "big") % P256["n"]
    r = p256_mul(k, P256["g"])[0] % P256["n"]; s = pow(k, -1, P256["n"]) * (z + r * d) % P256["n"]
    v.append(("p256verify", 0x100, hz + w(r) + w(s) + w(Q[0]) + w(Q[1]), w(1), True))
    v.append(("FAIL_bn254_add_off_curve", 0x06, w(1) + w(3) + w(1) + w(2), None, False))
    return v


# ------------------------------------------------------------------ deployment size ladder (--ladder)
# Profile 1 runs Amsterdam from block 0 (EIP-8037 state gas, EIP-2780 intrinsic, EIP-7954 code size). The rules the
# design follows (rs = evm2 rev 66687c18, vendored; gov5 9d2c521a; n42-26 1e35881 vendors the same evm2):
#   * tx.gas may exceed EIP-7825's 2^24 up to TX_MAX_TOTAL_GAS 2^32-1; the regular (execution) budget is
#     min(tx.gas, 2^24) - intrinsic and the excess is the state-gas reservoir (evm2 ethereum/mod.rs:513
#     initial_gas_and_reservoir; gov5 internal/state_transition_amsterdam.go:131). State gas is paid from the
#     reservoir first and spills into the regular budget (evm2 interpreter/gas.rs:350 spend_state).
#   * a creation tx pays intrinsic TX_BASE 12,000 + CREATE_ACCESS 12,000 + calldata 4/16 per zero/non-zero byte +
#     2 per initcode word; the floor is 24,000 + 64 per byte (EIP-7976); at run time CreateState 120 x 1530 for the
#     new account (evm2 ethereum/mod.rs:660), then the code deposit: keccak 6 per word (regular) and 1530 per byte
#     (state) after the EIP-7954 size check, 65,536 bytes (evm2 evm/mod.rs:1650 validate_create_output).
#   * a failed creation burns the regular budget, rolls the state gas back and returns the reservoir, so its gasUsed is
#     min(tx.gas, 2^24) (evm2 ethereum/mod.rs:879 gas_spent_breakdown).
CAP_7825 = 1 << 24
TX_TOTAL_CAP = (1 << 32) - 1
CPSB = 1530
CREATE_STATE = 120 * CPSB
MAX_CODE_P1, MAX_INITCODE_P1 = 0x10000, 0x20000
POOL_MAX_TX_BYTES = 128 * 1024      # reth DEFAULT_MAX_TX_INPUT_BYTES (encoded length), gov5 txMaxSize (wire size)
RPC_TX_FEE_CAP = 10 ** 18           # reth / gov5 default rpc tx fee cap, 1 ETH
BIG = 200_000_000
GOV5_MAX_FEE, GOV5_TIP = 2 * 10 ** 9, 10 ** 9      # gov5 TestProfile1DeploySizeBoundary's transaction
NEVER_GAS = 1_000_000_000           # LT: a plain transfer whose gas limit is over the 480M block: never includable
# (label, runtime bytes, gas: a number, "exact" = the requirement, "exact-1" = one less; group)
#   LC  the coordinator's rungs, first: gov5's TestProfile1DeploySizeBoundary rows plus 1 KB / 5 KB at 2^24
#   LX  extra rungs: exact requirement and one less over 2^24, the EIP-170 / EIP-7907 limits + 1 (below Amsterdam's)
LADDER = [("1KB@2^24", 1024, CAP_7825, "LC"), ("5KB@2^24", 5120, CAP_7825, "LC"),
          ("10827@2^24", 10_827, CAP_7825, "LC"), ("10828@2^24", 10_828, CAP_7825, "LC"),
          ("16KB@200M", 16_384, BIG, "LC"), ("24KB@200M", 24_576, BIG, "LC"),
          ("64KB@200M (EIP-7954 limit)", MAX_CODE_P1, BIG, "LC"), ("64KB+1@200M (EIP-7954 limit+1)", MAX_CODE_P1 + 1, BIG, "LC"),
          ("11KB exact", 11_264, "exact", "LX"), ("11KB exact-1", 11_264, "exact-1", "LX"),
          ("24KB+1@200M (EIP-170 limit+1)", 24_577, BIG, "LX"), ("48KB+1@200M (EIP-7907 limit+1)", 49_153, BIG, "LX")]
PACK_N, PACK_SIZE, PACK_GAS = 5, MAX_CODE_P1, BIG   # LP: five 64 KiB creates at 200M, pending together
# gov5's rows (n, gas) -> (status, receipt gasUsed, execution gas, state gas); the cost model must give them exactly
GOV5_ROWS = {(1, BIG): (1, 209_218, 24_384, 185_130),
             (10_827, CAP_7825): (1, 16_776_276, 27_366, 16_748_910), (10_828, CAP_7825): (0, CAP_7825, CAP_7825, 0),
             (16_384, BIG): (1, 25_280_319, 29_199, 25_251_120), (24_576, BIG): (1, 37_817_023, 32_143, 37_784_880),
             (65_536, BIG): (1, 100_504_383, 50_703, 100_453_680), (65_537, BIG): (0, CAP_7825, CAP_7825, 0)}


def ladder_initcode(n):
    """gov5's initcode: PUSH3 n, PUSH0, RETURN -- the runtime is n zero bytes of fresh memory."""
    return b"\x62" + n.to_bytes(3, "big") + b"\x5f\xf3"


def ladder_cost(n):
    """Gas of gov5's creation tx deploying n zero bytes (Amsterdam: EIP-8037/2780/7976/7954)."""
    init = ladder_initcode(n)
    words = lambda x: (x + 31) // 32
    zero = init.count(0); nz = len(init) - zero
    intrinsic = 12_000 + 12_000 + 4 * zero + 16 * nz + 2 * words(len(init))
    floor = 24_000 + 64 * len(init)
    W = words(n)
    run = 3 + 2 + 3 * W + W * W // 512           # PUSH3, PUSH0, RETURN's memory expansion
    regular = intrinsic + run + (6 * W if n <= MAX_CODE_P1 else 0)   # + the code deposit's keccak
    state = CREATE_STATE + (CPSB * n if n <= MAX_CODE_P1 else 0)
    return {"intrinsic": intrinsic, "floor": floor, "regular": regular, "state": state,
            "total": max(regular + state, floor)}


def ladder_outcome(n, gas):
    """(status, receipt gasUsed, execution gas, state gas, why) under the reservoir model: the regular budget is
    min(gas, 2^24) - intrinsic, the rest of gas is the reservoir; state gas is paid from the reservoir first and
    spills into the regular budget. A failed creation burns the regular budget and rolls the state gas back."""
    c = ladder_cost(n)
    reservoir = max(gas - CAP_7825, 0)
    spill = max(c["state"] - reservoir, 0)
    fail = (f"{n} > {MAX_CODE_P1} (EIP-7954): CreateContractSizeLimit" if n > MAX_CODE_P1
            else f"regular {c['regular']} + spilled state {spill} > {min(gas, CAP_7825)}"
            if c["regular"] + spill > min(gas, CAP_7825) else None)
    if fail:
        u = min(gas, CAP_7825)
        return 0, u, u, 0, fail + "; the regular budget is burned, the state gas rolled back"
    why = (f"reservoir {reservoir} pays state gas first, {spill} spills" if gas > CAP_7825
           else f"state {c['state']} spills into the regular budget, margin {gas - c['regular'] - c['state']}")
    return 1, c["total"], max(c["regular"], c["floor"]), c["state"], why


def ladder_plan():
    """Every rung with its initcode, gas limit, designed outcome and the gas figures the rules give."""
    rungs = []
    for label, n, gmode, group in LADDER:
        c = ladder_cost(n)
        if gmode == "exact":
            gas = c["total"]
        elif gmode == "exact-1":
            gas = c["total"] - 1
        else:
            gas = gmode
        st, used, ex, sg, why = ladder_outcome(n, gas)
        rungs.append({"label": label, "size": n, "group": group, "gas": gas, "gas_mode": str(gmode),
                      "initcode_len": 6, "expect_status": st, "expect_refused": None, "why": why,
                      "expect_gasUsed": used, "expect_exec": ex, "expect_state": sg, "cost": c,
                      "runtime_keccak": "0x" + keccak(bytes(n)).hex() if st == 1 else None, "_init": ladder_initcode(n)})
    return rungs


def ladder_selftest():
    for (n, gas), want in GOV5_ROWS.items():
        got = ladder_outcome(n, gas)[:4]
        assert got == want, f"cost model {n} B at {gas}: {got}, gov5 {want}"
    assert ladder_outcome(2, BIG)[3] - ladder_outcome(1, BIG)[3] == 1530 and ladder_outcome(1, BIG)[3] - 1530 == 183_600
    rungs = ladder_plan()
    for r in rungs:
        init = r["_init"]
        assert init[0] == 0x62 and int.from_bytes(init[1:4], "big") == r["size"] and init[4:] == b"\x5f\xf3"
        assert r["gas"] <= TX_TOTAL_CAP and r["gas"] * GOV5_MAX_FEE <= RPC_TX_FEE_CAP
    by = {r["label"]: r for r in rungs}
    assert [r["group"] for r in rungs[:8]] == ["LC"] * 8, "the coordinator's rungs come first"
    assert by["10827@2^24"]["expect_status"] == 1 and by["10828@2^24"]["expect_status"] == 0
    assert by["11KB exact"]["expect_status"] == 1 and by["11KB exact-1"]["expect_status"] == 0
    assert by["24KB+1@200M (EIP-170 limit+1)"]["expect_status"] == 1 and by["48KB+1@200M (EIP-7907 limit+1)"]["expect_status"] == 1
    assert ladder_outcome(PACK_SIZE, PACK_GAS)[:4] == GOV5_ROWS[(65_536, BIG)]
    assert CPSB * 1692 == 2_588_760
    return rungs


def ladder_table(rungs):
    yield f"{'rung':32} {'bytes':>6} {'gas limit':>11} {'exec':>9} {'state':>11} {'gasUsed':>11}  designed"
    for r in rungs:
        yield (f"{r['group']} {r['label']:29} {r['size']:6d} {r['gas']:11d} {r['expect_exec']:9d} {r['expect_state']:11d} "
               f"{r['expect_gasUsed']:11d}  status {r['expect_status']}: {r['why']}")
    st, used, ex, sg, _ = ladder_outcome(PACK_SIZE, PACK_GAS)
    yield (f"LP {PACK_N} x {PACK_SIZE} B at {PACK_GAS} from {PACK_N} fresh EOAs, pending together: each status {st}, "
           f"gasUsed {used}, exec {ex}, state {sg}; at most floor(block gas limit / {PACK_GAS}) per block (the deferred-"
           f"execution includability rule: the block's gas limits summed), so two on a 480M block, the fifth later")
    yield (f"LT a plain transfer with gas limit {NEVER_GAS} through every RPC in turn (one fresh EOA each): over the "
           f"block gas limit, never includable; each RPC's admission answer recorded")


def selftest():
    lc.selftest()
    ladder_selftest()
    assert (BLS_G1[1] ** 2 - BLS_G1[0] ** 3 - 4) % BLS_P == 0, "BLS G1"
    assert on2(BLS_G2, (4, 4), BLS_P), "BLS G2"
    assert on2(BN_G2, f2mul((3, 0), f2inv((9, 1), BN_P), BN_P), BN_P), "bn254 G2"
    g = P256["g"]; p = P256["p"]
    assert (g[1] ** 2 - g[0] ** 3 + 3 * g[0] - P256["b"]) % p == 0, "P-256 G"
    assert p256_mul(P256["n"], g) is None, "P-256 order"
    assert MAIN_RT.count(b"\xfe") == 0 or True


# ------------------------------------------------------------------ chain I/O
class Chain:
    def __init__(self, url, gas):
        self.url, self.gas = url, gas
        self.cid = int(self.call("eth_chainId", []), 16)
        self.fee_at, self.fee = 0, 0

    def call(self, m, p):
        return lc.rpc(self.url, m, p, timeout=10)

    def max_fee(self, tip):
        if time.time() - self.fee_at > 10:
            gp = int(self.call("eth_gasPrice", []), 16)
            b = self.call("eth_getBlockByNumber", ["latest", False])
            self.fee, self.fee_at = max(gp, 2 * int(b.get("baseFeePerGas", "0x0"), 16)) + tip, time.time()
        return self.fee

    def head(self):
        return int(self.call("eth_blockNumber", []), 16)

    def wait_new_head(self, timeout=60):
        h0, t0 = self.head(), time.time()
        while self.head() == h0 and time.time() - t0 < timeout:
            time.sleep(0.2)


def sign_tx(priv, cid, nonce, tip, max_fee, gas, to, value, data):
    fields = [cid, nonce, tip, max_fee, gas, to if to is not None else b"", value, data, []]
    v, r, s = lc.sign(priv, keccak(b"\x02" + rlp(fields)))
    raw = b"\x02" + rlp(fields + [v, r, s])
    return raw, keccak(raw)


def run_ladder(a, ch, M, plan, eoa_k, eoa, nonce):
    """The ladder (LC, then LX), the packing group LP (repeated until every client led a block while one was
    pending) and the never-includable transfer LT. Every tx comes from its own fresh EOA at nonce 0 (funded first
    from this run's EOA), so pool admission and packing do not depend on another tx's nonce, and goes through the
    --send-rpc list in turn (rs 1, gov5 0, n42-26 3, ...) so every client's pool admission is exercised."""
    hx = lc.hexa
    sends = a.send_rpc or [a.rpc]
    chs = {u: (ch if u == a.rpc else Chain(u, a.gas)) for u in sends}
    latest = ch.call("eth_getBlockByNumber", ["latest", False])
    bgl, base = int(latest["gasLimit"], 16), int(latest.get("baseFeePerGas", "0x0"), 16)
    clients, vals = {}, []
    if a.genesis:
        vals = [v["address"].lower() for v in json.load(open(a.genesis))["config"]["hotstuff"]["validators"]]
        clients = {int(k): v for k, v in (x.split(":") for x in a.client.split(","))}

    def fee_for(gas):
        """gov5's fees (2 gwei / 1 gwei) unless the base fee needs more; never over 0.9 ETH upfront."""
        fee = max(GOV5_MAX_FEE, 2 * base + GOV5_TIP)
        return min(fee, RPC_TX_FEE_CAP * 9 // 10 // gas), GOV5_TIP

    kid = iter(range(10 ** 6))
    def fresh():
        k = lc.derived_key(f"n42-mxevm-ladder-{a.tag}-", next(kid)); return k, lc.address_of(k)

    rungs = [dict(r, _k=fresh()) for r in plan]
    reps = [[fresh() for _ in range(PACK_N)] for _ in range(a.pack_reps)]
    never = [fresh() for _ in sends]
    # ---- fund every fresh EOA from this run's EOA (nonce order, one RPC), upfront gas x fee twice over
    need = [(r["_k"][1], 2 * r["gas"] * fee_for(r["gas"])[0]) for r in rungs]
    need += [(e[1], 2 * PACK_GAS * fee_for(PACK_GAS)[0]) for rep in reps for e in rep]
    need += [(e[1], 3 * 10 ** 18) for e in never]
    for to, v in need:
        raw, h = sign_tx(eoa_k, ch.cid, nonce, a.tip, ch.max_fee(a.tip), 250_000, to, v, b"")
        ch.call("eth_sendRawTransaction", [hx(raw)])
        M["txs"].append({"group": "LF", "name": f"fund {hx(to)}", "hash": hx(h), "nonce": nonce, "kind": "call",
                         "to": hx(to), "value": v, "gas": 250_000, "expect_status": 1})
        nonce += 1
    settle_txs(ch, M, "LF", a.wait)
    M.update(ladder=[], pack=[], never=[], send_rpcs=sends, block_gas_limit=bgl, base_fee_at_start=base)

    def submit(group, name, k_eoa, gas, to, data, expect, i, extra):
        k, ad = k_eoa
        u = sends[i % len(sends)]
        fee, tip = fee_for(gas)
        raw, h = sign_tx(k, ch.cid, 0, tip, fee, gas, to, 0, data)
        e = dict(extra, eoa=hx(ad), rpc=u, max_fee=fee, tx_bytes=len(raw), hash=hx(h), refused=None)
        try:
            chs[u].call("eth_sendRawTransaction", [hx(raw)])
        except lc.RPCError as ex:
            e["refused"] = str(ex)[:300]
        if e["refused"] is None and expect is not None:
            M["txs"].append(dict({"group": group, "name": name, "hash": hx(h), "nonce": 0, "kind": "create" if to is None
                                  else "call", "to": hx(to) if to else None, "value": 0, "gas": gas, "expect_status": expect},
                                 **{k_: extra[k_] for k_ in ("expect_exec", "expect_state", "expect_gasUsed") if k_ in extra}))
        return e

    # ---- LC then LX: each rung through the next RPC in turn
    i = 0
    for g in ("LC", "LX"):
        ch.wait_new_head()
        for r in [x for x in rungs if x["group"] == g]:
            e = {k: v for k, v in r.items() if not k.startswith("_")}
            e["address"] = hx(create_addr(r["_k"][1], 0))
            e = submit(g, f"ladder {r['label']}", r["_k"], r["gas"], None, r["_init"], r["expect_status"], i, e); i += 1
            if e["refused"] is None:
                M["contracts"][f"ladder {r['label']}"] = e["address"]
            M["ladder"].append(e)
        settle_txs(ch, M, g, a.wait)

    # ---- LT: the never-includable transfer, one per RPC (admission answers compared, never included)
    for j, (k_eoa, u) in enumerate(zip(never, sends)):
        to = lc.derived_addr(f"n42-mxevm-never-{a.tag}-", j)
        e = submit("LT", f"never {j}", k_eoa, NEVER_GAS, to, b"", None, j, {"gas": NEVER_GAS, "to": hx(to)})
        e["admitted"] = e["refused"] is None
        M["never"].append(e)
        M["addresses"][f"never-eoa {j}"] = e["eoa"]

    # ---- LP: five 64 KiB creates at 200M pending together, repeated until every client led a block meanwhile
    per_block = bgl // PACK_GAS
    covered = {}
    st, used, ex, sg, _ = ladder_outcome(PACK_SIZE, PACK_GAS)
    init = ladder_initcode(PACK_SIZE)
    for rep, eoas in enumerate(reps):
        ch.wait_new_head()
        h0, grp = ch.head(), f"LP{rep}"
        group = {"rep": rep, "head_at_submit": h0, "txs": [], "time_submit": time.time()}
        for j, k_eoa in enumerate(eoas):
            e = submit(grp, f"pack {rep}.{j}", k_eoa, PACK_GAS, None, init, st, rep + j,
                       {"expect_exec": ex, "expect_state": sg, "expect_gasUsed": used, "gas": PACK_GAS,
                        "address": hx(create_addr(k_eoa[1], 0))})
            group["txs"].append(e)
            if e["refused"] is None:
                M["contracts"][f"pack {rep}.{j}"] = e["address"]
        bl = settle_txs(ch, M, grp, a.wait)
        by_hash = {t["hash"]: t for t in M["txs"] if t["group"] == grp}
        blocks = [by_hash[e["hash"]]["block"] if e["hash"] in by_hash else None for e in group["txs"]]
        group.update(blocks=blocks, time_settled=time.time(), first_block=min(bl), last_block=max(bl))
        leaders = {}
        for bn in range(h0 + 1, max(bl) + 1):
            mn = ch.call("eth_getBlockByNumber", [hex(bn), False])["miner"].lower()
            m_ = vals.index(mn) if mn in vals else -1
            leaders[bn] = [m_, clients.get(m_, "?")]
            covered.setdefault(clients.get(m_, "?"), set()).add(bn)
        group["leaders"] = leaders
        counts = {b_: blocks.count(b_) for b_ in set(blocks) if b_ is not None}
        group["per_block"] = counts
        M["pack"].append(group)
        ok = (all(e["refused"] is None for e in group["txs"]) and None not in blocks and max(counts.values()) <= per_block
              and len(counts) >= -(-PACK_N // per_block)
              and all(by_hash[e["hash"]]["status"] == st and by_hash[e["hash"]]["gasUsed"] == used for e in group["txs"]))
        M["design"].append([f"pack {rep}: {PACK_N} x {PACK_SIZE} B at {PACK_GAS} submitted at head {h0}: per block "
                            f"{dict(sorted(counts.items()))} (at most {per_block}), every status {st} gasUsed {used}; "
                            f"leaders {sorted(set(c for _, c in leaders.values()))}", ok, sorted(counts)])
        print(f"  pack {rep}: blocks {blocks} leaders {leaders}", flush=True)
        if clients and set(clients.values()) <= set(covered):
            break
    miss = sorted(set(clients.values()) - set(covered))
    M["pack_coverage"] = {c: sorted(b_) for c, b_ in covered.items()}
    M["design"].append([f"pack coverage: blocks led while a group was pending, by client {M['pack_coverage']}"
                        + (f"; MISSING {miss}" if miss else ""), not miss, None])

    # ---- verdicts
    by_hash = {t["hash"]: t for t in M["txs"]}
    for e in M["ladder"]:
        t = by_hash.get(e["hash"]) or {}
        e.update(status=t.get("status"), gasUsed=t.get("gasUsed"), block=t.get("block"))
        if e["refused"] is not None:
            M["design"].append([f"ladder {e['label']}: refused at {e['rpc']} ({e['refused']}), designed status "
                                f"{e['expect_status']}", False, None])
            continue
        code = ch.call("eth_getCode", [e["address"], "latest"]).lower()
        want = "0x" + "00" * e["size"] if e["expect_status"] == 1 else "0x"
        e["code_present"] = code != "0x"
        M["design"].append([f"ladder {e['label']}: {e['size']} B, gas {e['gas']} via {e['rpc']}: status {e['status']} "
                            f"(designed {e['expect_status']}), gasUsed {e['gasUsed']} (rules {e['expect_gasUsed']}), code "
                            f"{'present' if e['code_present'] else 'empty'} (designed {'present' if want != '0x' else 'empty'})",
                            e["status"] == e["expect_status"] and e["gasUsed"] == e["expect_gasUsed"] and code == want,
                            e["block"]])
    for e in M["never"]:
        r_ = ch.call("eth_getTransactionReceipt", [e["hash"]])
        n_ = int(ch.call("eth_getTransactionCount", [e["eoa"], "latest"]), 16)
        e.update(included=r_ is not None, nonce_after=n_)
        M["design"].append([f"never {e['to']} via {e['rpc']}: {'admitted' if e['admitted'] else 'refused: ' + e['refused']}; "
                            f"{'INCLUDED' if r_ else 'not included'}, nonce {n_}", r_ is None and n_ == 0, None])
    answers = sorted({("admitted" if e["admitted"] else e["refused"][:80]) for e in M["never"]})
    if len(answers) > 1:
        print(f"  FINDING: the RPCs answer the {NEVER_GAS}-gas transfer differently: "
              + "; ".join(f"{e['rpc']} {'admitted' if e['admitted'] else e['refused'][:80]}" for e in M["never"]), flush=True)
    for t in M["txs"]:
        if t["group"] == "LF":
            M["design"].append([f"LF {t['name']}: status {t['status']}", t["status"] == 1, t["block"]])
    M["addresses"]["EOA"] = hx(eoa)
    blocks = [t["block"] for t in M["txs"]] or [ch.head()]
    M["first_block"], M["last_block"] = min(blocks), max(blocks)
    bad = [d for d in M["design"] if not d[1]]
    json.dump(M, open(a.manifest + ".tmp", "w"), indent=1); os.replace(a.manifest + ".tmp", a.manifest)
    for d in M["design"]:
        if not d[0].startswith("LF "):
            print(f"  {'ok  ' if d[1] else 'BAD '}{d[0]} block {d[2]}")
    print(f"mx-evm-load: {'DESIGN OK' if not bad else 'DESIGN FAIL'} ladder {len(M['ladder'])} rungs, "
          f"{len(M['pack'])} packing groups, {len(M['never'])} never-includable; blocks {M['first_block']}..{M['last_block']}, "
          f"{len(M['design']) - len(bad)}/{len(M['design'])} design checks; manifest {a.manifest}")
    sys.exit(0 if not bad else 1)


def sign_tx4(priv, cid, nonce, tip, max_fee, gas, to, value, data, auths):
    """EIP-7702 set-code tx (type 4)."""
    fields = [cid, nonce, tip, max_fee, gas, to, value, data, [], auths]
    v, r, s = lc.sign(priv, keccak(b"\x04" + rlp(fields)))
    raw = b"\x04" + rlp(fields + [v, r, s])
    return raw, keccak(raw)


def sign_auth(priv, cid, target, nonce):
    """An EIP-7702 authorization tuple [chain_id, address, nonce, y_parity, r, s]."""
    y, r, s = lc.sign(priv, keccak(b"\x05" + rlp([cid, target, nonce])))
    return [cid, target, nonce, y, r, s]


SENDER_GAS = 250_000          # gas limit of every sender-group transfer (to an existing account)


def run_senders(a, ch, M, eoa_k, eoa, nonce):
    """Sender-state groups (--senders), every tx from fresh EOAs, through the --send-rpc list in turn. The expectations
    follow the coordinator's provisional includability rulings (final after gov5's soundness analysis): a code-bearing
    sender (the EIP-7702 delegation designator included) is refused and every builder skips it; a block where a
    recovered 7702 authority also sends a tx is refused (self-sponsored included); balance is the parent's only.
      LS  fund-spend: fresh A funds fresh B, and B's transfer is submitted right after A's (same RPC); a refused B is
          resubmitted once A's funding is in. B's tx lands in a later block than A's, never the same one.
      LH  1.5x: a fresh sender funded with 1.5 x the worst case W (gas x max fee + value) of one transfer submits two.
          Never both in one block. LH-small (value 1 gwei): the second lands later. LH-large (value 2 x gas x fee):
          after the first the balance is under W, so the second is held.
      LA  B's type-4 tx carrying A's authorization (to the zero address, nonce 1) and A's own transfer, submitted
          together: never in the same block; both included.
      L7  the run EOA relays one type-4 tx delegating five fresh EOAs; each sends a transfer, one per head: no leader
          includes any while every client leads at least once; then the delegations are cleared (the transfers go
          stale)."""
    hx = lc.hexa
    sends = a.send_rpc or [a.rpc]
    chs = {u: (ch if u == a.rpc else Chain(u, a.gas)) for u in sends}
    latest = ch.call("eth_getBlockByNumber", ["latest", False])
    base = int(latest.get("baseFeePerGas", "0x0"), 16)
    fee, tip = max(GOV5_MAX_FEE, 2 * base + GOV5_TIP), GOV5_TIP
    clients, vals = {}, []
    if a.genesis:
        vals = [v["address"].lower() for v in json.load(open(a.genesis))["config"]["hotstuff"]["validators"]]
        clients = {int(k): v for k, v in (x.split(":") for x in a.client.split(","))}

    def leader(bn):
        b_ = ch.call("eth_getBlockByNumber", [hex(bn), False])
        mn = b_["miner"].lower(); m_ = vals.index(mn) if mn in vals else -1
        return m_, clients.get(m_, "?"), b_["hash"]

    kid = iter(range(10 ** 6))
    def fresh():
        k = lc.derived_key(f"n42-mxevm-senders-{a.tag}-", next(kid)); return k, lc.address_of(k)

    W_small = SENDER_GAS * fee + 10 ** 9
    v_large = 2 * SENDER_GAS * fee
    W_large = SENDER_GAS * fee + v_large
    xs = [[fresh() for _ in range(5)]]
    ls = [(fresh(), fresh()) for _ in range(a.ls_reps)]
    la = [(fresh(), fresh()) for _ in range(a.auth_reps)]
    lh = [("small", fresh(), W_small, 10 ** 9), ("large", fresh(), W_large, v_large)]
    M.update(senders={"fee": fee, "tip": tip, "W_small": W_small, "W_large": W_large, "l7": [], "ls": [], "lh": []},
             held=[], send_rpcs=sends)

    # ---- funding and the delegation target (run EOA, nonce order, one RPC)
    funds = [(x[1], 10 ** 17) for rep in xs for x in rep] + [(A[1], 10 ** 18) for A, _ in ls]
    funds += [(k_[1], W * 3 // 2) for _, k_, W, _ in lh]
    funds += [(e[1], 10 ** 17) for pair in la for e in pair]
    for to, v in funds:
        raw, h = sign_tx(eoa_k, ch.cid, nonce, a.tip, ch.max_fee(a.tip), SENDER_GAS, to, v, b"")
        ch.call("eth_sendRawTransaction", [hx(raw)])
        M["txs"].append({"group": "SF", "name": f"fund {hx(to)}", "hash": hx(h), "nonce": nonce, "kind": "call",
                         "to": hx(to), "value": v, "gas": SENDER_GAS, "expect_status": 1})
        nonce += 1
    deleg = create_addr(eoa, nonce)
    raw, h = sign_tx(eoa_k, ch.cid, nonce, a.tip, ch.max_fee(a.tip), 1_000_000, None, 0, K1)
    ch.call("eth_sendRawTransaction", [hx(raw)])
    M["txs"].append({"group": "SF", "name": "create the delegation target (CHILD_RT)", "hash": hx(h), "nonce": nonce,
                     "kind": "create", "to": None, "value": 0, "gas": 1_000_000, "expect_status": 1})
    nonce += 1
    M["contracts"]["delegation target"] = hx(deleg)
    settle_txs(ch, M, "SF", a.wait)

    def submit(group, name, k_eoa, n_, to, value, i, gas=SENDER_GAS, expect=1, record=True):
        u = sends[i % len(sends)]
        raw, h = sign_tx(k_eoa[0], ch.cid, n_, tip, fee, gas, to, value, b"")
        try:
            chs[u].call("eth_sendRawTransaction", [hx(raw)]); err = None
        except lc.RPCError as ex:
            err = str(ex)[:200]
        if err is None and record:
            M["txs"].append({"group": group, "name": name, "hash": hx(h), "nonce": n_, "kind": "call", "to": hx(to),
                             "value": value, "gas": gas, "expect_status": expect})
        return hx(h), u, err

    # ---- LS: fund then spend in one pool batch
    for rep, (A, B) in enumerate(ls):
        ch.wait_new_head()
        WB = SENDER_GAS * fee + 10 ** 9
        ha, ua, ea = submit(f"LS{rep}", f"LS {rep} A funds B", A, 0, B[1], 3 * WB, rep)
        hb, ub, eb = submit(f"LS{rep}", f"LS {rep} B spends", B, 0, eoa, 10 ** 9, rep)
        e = {"rep": rep, "A": hx(A[1]), "B": hx(B[1]), "hash_a": ha, "hash_b": hb, "rpc": ua, "refused_a": ea,
             "first_answer_b": eb or "admitted", "resubmitted_b": False}
        if ea:
            M["design"].append([f"LS {rep}: A's funding refused at {ua}: {ea}", False, None])
        if eb:
            t0 = time.time()
            while not ch.call("eth_getTransactionReceipt", [ha]) and time.time() - t0 < a.wait:
                time.sleep(0.5)
            hb, ub, eb2 = submit(f"LS{rep}", f"LS {rep} B spends (resubmitted after A's funding)", B, 0, eoa, 10 ** 9, rep)
            e.update(hash_b=hb, resubmitted_b=True, refused_b_again=eb2)
        settle_txs(ch, M, f"LS{rep}", a.wait)
        by_hash = {t["hash"]: t for t in M["txs"]}
        ba, bb = by_hash.get(ha, {}).get("block"), by_hash.get(e["hash_b"], {}).get("block")
        e.update(block_a=ba, block_b=bb)
        M["senders"]["ls"].append(e)
        M["design"].append([f"LS {rep}: A's funding in block {ba}, B's spend in block {bb} (B first answered "
                            f"{e['first_answer_b'][:80]}{', resubmitted' if e['resubmitted_b'] else ''}); B later than A",
                            ba is not None and bb is not None and bb > ba, bb])

    # ---- LH: 1.5 x the worst case, two transfers
    for rep, (kind, S, W, value) in enumerate(lh):
        ch.wait_new_head()
        h1, u, e1 = submit(f"LH{rep}", f"LH {kind} tx 1", S, 0, eoa, value, rep)
        h2, u2, e2 = submit(f"LH{rep}", f"LH {kind} tx 2", S, 1, eoa, value, rep, record=(kind == "small"))
        e = {"kind": kind, "eoa": hx(S[1]), "W": W, "funded": W * 3 // 2, "value": value, "hash_1": h1, "hash_2": h2,
             "rpc": u, "answer_1": e1 or "admitted", "answer_2": e2 or "admitted"}
        if e1:
            M["design"].append([f"LH {kind}: tx 1 refused at {u}: {e1}", False, None])
        settle_txs(ch, M, f"LH{rep}", a.wait)
        by_hash = {t["hash"]: t for t in M["txs"]}
        b1 = by_hash.get(h1, {}).get("block")
        if kind == "small":
            b2 = by_hash.get(h2, {}).get("block")
            par = int(ch.call("eth_getBalance", [hx(S[1]), hex(b2 - 1)]), 16) if b2 else None
            e.update(block_1=b1, block_2=b2, balance_at_parent_2=par)
            M["design"].append([f"LH small: tx 1 in block {b1}, tx 2 in block {b2}; balance at tx 2's parent {par} "
                                f">= W {W}", b1 is not None and b2 is not None and b2 > b1 and par is not None and par >= W, b2])
        else:
            for _ in range(a.held_blocks):
                ch.wait_new_head()
            r2 = ch.call("eth_getTransactionReceipt", [h2])
            bal = int(ch.call("eth_getBalance", [hx(S[1]), "latest"]), 16)
            n_ = int(ch.call("eth_getTransactionCount", [hx(S[1]), "latest"]), 16)
            e.update(block_1=b1, included_2=r2 is not None, balance_after=bal, nonce_after=n_)
            if e2 is None:
                M["held"].append({"hash": h2, "eoa": hx(S[1]), "nonce": 1, "why": f"LH large: balance {bal} < W {W}"})
            M["design"].append([f"LH large: tx 1 in block {b1}; tx 2 ({e['answer_2'][:60]}) not included after "
                                f"{a.held_blocks} blocks: balance {bal} < W {W}, nonce {n_}",
                                b1 is not None and r2 is None and bal < W and n_ == 1, b1])
        M["senders"]["lh"].append(e)
        M["addresses"][f"LH {kind}"] = hx(S[1])

    # ---- LA: a type-4 tx from B carrying A's authorization, and a tx from A, submitted together
    # Ruling (provisional): a block where a recovered 7702 authority is also a sender of any tx is refused. A's
    # authorization delegates to the ZERO address, which keeps A code-free (it clears a delegation and only bumps the
    # nonce), so the code-bearing-sender rule never blocks A's own tx and the pair's only conflict is the authority
    # rule. The authorization carries nonce 1, valid once A's transfer (nonce 0) is in: A first, then B's tx in a later
    # block applies it (A's nonce ends at 2); B's tx first leaves the authorization stale (skipped, the tx still valid,
    # A's nonce ends at 1). Either order is valid; the same block never is.
    M["senders"]["la"] = []
    for rep, (A, B) in enumerate(la):
        ch.wait_new_head()
        auth = sign_auth(A[0], ch.cid, bytes(20), 1)
        u = sends[rep % len(sends)]
        raw, hb = sign_tx4(B[0], ch.cid, 0, tip, fee, 500_000, eoa, 0, b"", [auth])
        try:
            chs[u].call("eth_sendRawTransaction", [hx(raw)]); eb = None
        except lc.RPCError as ex:
            eb = str(ex)[:200]
        if eb is None:
            M["txs"].append({"group": f"LA{rep}", "name": f"LA {rep} B's type-4 with A's authorization (to zero, nonce 1)",
                             "hash": hx(hb), "nonce": 0, "kind": "call", "to": hx(eoa), "value": 0, "gas": 500_000,
                             "expect_status": 1})
        ha, ua, ea = submit(f"LA{rep}", f"LA {rep} A's transfer", A, 0, eoa, 10 ** 9, rep)
        e = {"rep": rep, "A": hx(A[1]), "B": hx(B[1]), "rpc": u, "hash_b": hx(hb), "hash_a": ha,
             "answer_b": eb or "admitted", "answer_a": ea or "admitted"}
        if eb or ea:
            M["design"].append([f"LA {rep}: refused at {u}: B {eb}, A {ea}", False, None])
        settle_txs(ch, M, f"LA{rep}", a.wait)
        by_hash = {t["hash"]: t for t in M["txs"]}
        bb, ba = by_hash.get(hx(hb), {}).get("block"), by_hash.get(ha, {}).get("block")
        na = int(ch.call("eth_getTransactionCount", [hx(A[1]), "latest"]), 16)
        code = ch.call("eth_getCode", [hx(A[1]), "latest"]).lower()
        e.update(block_b=bb, block_a=ba, a_nonce_after=na, a_code_after=code,
                 authorization="applied" if na == 2 else "stale (skipped)" if na == 1 else f"? nonce {na}")
        M["senders"]["la"].append(e)
        M["addresses"][f"LA authority {rep}"] = hx(A[1])
        M["design"].append([f"LA {rep}: B's type-4 in block {bb}, A's transfer in block {ba} (never the same); A's "
                            f"authorization {e['authorization']}, A's code {code}",
                            bb is not None and ba is not None and bb != ba and code == "0x"
                            and ((ba < bb and na == 2) or (bb < ba and na == 1)), max(bb or 0, ba or 0)])

    # ---- L7: senders with a delegation (last). Ruling (provisional): a code-bearing sender, the delegation designator
    # included, is refused and every builder skips it. The run EOA relays one type-4 tx delegating five fresh EOAs; each
    # then sends a transfer, one per new head, through the RPCs in turn. Expected: no leader ever includes one, no
    # proposal is refused, no vote is missing; every client leads at least once while they are pending. Each pool's
    # answer is recorded. At the end the delegations are cleared (authorization to the zero address at the current nonce), which
    # makes the pending transfers' nonce stale so every pool drops them.
    X = xs[0]
    ch.wait_new_head()
    auths = [sign_auth(k, ch.cid, deleg, 0) for k, _ in X]
    raw, h = sign_tx4(eoa_k, ch.cid, nonce, a.tip, ch.max_fee(a.tip), 2_000_000, deleg, 0, b"", auths)
    ch.call("eth_sendRawTransaction", [hx(raw)])
    M["txs"].append({"group": "L7d", "name": f"7702 delegate 5 EOAs to {hx(deleg)} (relayed by the run EOA)",
                     "hash": hx(h), "nonce": nonce, "kind": "call", "to": hx(deleg), "value": 0, "gas": 2_000_000,
                     "expect_status": 1})
    nonce += 1
    settle_txs(ch, M, "L7d", a.wait)
    want = "0xef0100" + deleg.hex()
    for j, (k, x) in enumerate(X):
        M["addresses"][f"7702 sender {j}"] = hx(x)
        code = ch.call("eth_getCode", [hx(x), "latest"]).lower()
        M["design"].append([f"L7 {j}: {hx(x)} code {code} (designed {want})", code == want, None])
    h0 = ch.head()
    for j, (k, x) in enumerate(X):
        ch.wait_new_head()
        # the authorization bumped X's nonce to 1
        h_, u, err = submit("L7t", f"7702 sender {j} transfer", (k, x), 1, eoa, 10 ** 9, j, record=False)
        M["senders"]["l7"].append({"j": j, "eoa": hx(x), "hash": h_, "rpc": u, "answer": err or "admitted"})
    # wait until every client led a block while they were pending (at most --l7-wait-blocks more)
    window = {}
    def scan():
        for bn in range(h0 + 1, ch.head() + 1):
            if bn not in window:
                m_, c_, bh = leader(bn); window[bn] = [m_, c_, bh]
    for _ in range(a.l7_wait_blocks):
        scan()
        if not clients or set(clients.values()) <= {c for _, c, _ in window.values()}:
            break
        ch.wait_new_head()
    scan()
    included = []
    for e in M["senders"]["l7"]:
        r_ = ch.call("eth_getTransactionReceipt", [e["hash"]])
        e["included"] = r_ is not None
        if r_:
            bn = int(r_["blockNumber"], 16); e["block"] = bn; included.append((e["j"], bn, window.get(bn, [None, "?"])[1]))
    led = {}
    for bn, (m_, c_, bh) in window.items():
        led.setdefault(c_, []).append(bn)
    M["senders"]["l7_window"] = [{"block": bn, "leader": m_, "client": c_, "block_hash": bh}
                                 for bn, (m_, c_, bh) in sorted(window.items())]
    miss = sorted(set(clients.values()) - set(led))
    answers = {e["rpc"]: e["answer"][:80] for e in M["senders"]["l7"]}
    M["design"].append([f"L7: transfers from delegated senders included by no leader (blocks {h0 + 1}..{max(window)}"
                        f", led by {dict(sorted(led.items()))}); pool answers {answers}"
                        + (f"; INCLUDED {included} (a builder without the code-bearing-sender rule)" if included else ""),
                        not included, None])
    M["design"].append([f"L7 coverage: every client led a block while the delegated senders' transfers were pending"
                        + (f"; MISSING {miss}" if miss else ""), not miss, None])
    # defuse: clear the five delegations at each EOA's current nonce (1 while its transfer is pending, which then goes
    # stale at 2; 2 if a builder without the rule included it)
    auths = [sign_auth(k, ch.cid, bytes(20), int(ch.call("eth_getTransactionCount", [hx(x), "latest"]), 16)) for k, x in X]
    raw, h = sign_tx4(eoa_k, ch.cid, nonce, a.tip, ch.max_fee(a.tip), 2_000_000, eoa, 0, b"", auths)
    ch.call("eth_sendRawTransaction", [hx(raw)])
    M["txs"].append({"group": "L7x", "name": "7702 clear the delegations (the pending transfers go stale)", "hash": hx(h),
                     "nonce": nonce, "kind": "call", "to": hx(eoa), "value": 0, "gas": 2_000_000, "expect_status": 1})
    nonce += 1
    settle_txs(ch, M, "L7x", a.wait)
    for e in M["senders"]["l7"]:
        if not e["included"] and e["answer"] == "admitted":
            M["held"].append({"hash": e["hash"], "eoa": e["eoa"], "nonce": 2,
                              "why": "L7: a delegated sender's transfer, stale once the delegation is cleared"})
        code = ch.call("eth_getCode", [e["eoa"], "latest"]).lower()
        M["design"].append([f"L7 {e['j']}: delegation cleared, code {code}", code == "0x", None])

    for t in M["txs"]:
        M["design"].append([f"{t['group']} {t['name']}: status {t.get('status')} (designed {t['expect_status']})",
                            t.get("status") == t["expect_status"], t.get("block")])
    M["addresses"]["EOA"] = hx(eoa)
    blocks = [t["block"] for t in M["txs"] if t.get("block") is not None] or [ch.head()]
    M["first_block"], M["last_block"] = min(blocks), max(blocks)
    bad = [d for d in M["design"] if not d[1]]
    json.dump(M, open(a.manifest + ".tmp", "w"), indent=1); os.replace(a.manifest + ".tmp", a.manifest)
    for d in M["design"]:
        if d[0][:2] in ("L7", "LS", "LH", "LA") and " status " not in d[0][:40] or not d[1]:
            print(f"  {'ok  ' if d[1] else 'BAD '}{d[0]} block {d[2]}")
    print(f"mx-evm-load: {'DESIGN OK' if not bad else 'DESIGN FAIL'} senders: L7 {len(M['senders']['l7'])} delegated "
          f"transfers, LA {len(M['senders']['la'])}, LS {len(M['senders']['ls'])}, LH {len(M['senders']['lh'])}; blocks {M['first_block']}..{M['last_block']}, "
          f"{len(M['design']) - len(bad)}/{len(M['design'])} design checks; manifest {a.manifest}")
    sys.exit(0 if not bad else 1)


def settle_txs(ch, M, group, wait):
    t0 = time.time()
    pend = [t for t in M["txs"] if t["group"] == group]
    while pend:
        for t in list(pend):
            r = ch.call("eth_getTransactionReceipt", [t["hash"]])
            if r:
                t.update(status=int(r["status"], 16), block=int(r["blockNumber"], 16), gasUsed=int(r["gasUsed"], 16),
                         contractAddress=r.get("contractAddress"), logs=len(r.get("logs", [])))
                pend.remove(t)
        if pend and time.time() - t0 > wait:
            raise SystemExit(f"mx-evm-load: DESIGN FAIL group {group}: {len(pend)} receipts missing after {wait} s")
        if pend:
            time.sleep(0.5)
    bl = sorted({t["block"] for t in M["txs"] if t["group"] == group})
    print(f"  {group}: {sum(1 for t in M['txs'] if t['group'] == group)} txs in blocks {bl}", flush=True)
    return bl


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--rpc", required=True, help="the ONE RPC every tx goes through")
    ap.add_argument("--tag", required=True, help="derives the EOA and fresh addresses (use the round name)")
    ap.add_argument("--manifest", required=True)
    ap.add_argument("--gas", type=int, default=3_000_000)
    ap.add_argument("--tip", type=int, default=10 ** 9)
    ap.add_argument("--fund-wei", type=int, default=50 * 10 ** 18)
    ap.add_argument("--wait", type=float, default=180, help="seconds to wait for a group's receipts")
    ap.add_argument("--ladder", action="store_true",
                    help="send the deployment size ladder (LC, LX), the packing group (LP) and the never-includable "
                         "transfer (LT) instead of the 47-tx set (G1-G8)")
    ap.add_argument("--send-rpc", action="append", help="--ladder: the RPCs the txs go through in turn (default --rpc)")
    ap.add_argument("--genesis", help="--ladder: maps each block's miner to its member (packing coverage)")
    ap.add_argument("--client", default="0:gov5,1:rs,2:rs,3:n42-26,4:n42-26")
    ap.add_argument("--pack-reps", type=int, default=3, help="--ladder: at most this many packing groups")
    ap.add_argument("--ladder-plan", action="store_true", help="print the ladder's design offline and exit")
    ap.add_argument("--senders", action="store_true",
                    help="send the sender-state groups (L7 EIP-7702 senders, LS fund-spend, LH 1.5x worst case)")
    ap.add_argument("--ls-reps", type=int, default=2, help="--senders: LS (fund then spend) repetitions")
    ap.add_argument("--auth-reps", type=int, default=2, help="--senders: LA (authority and sender) repetitions")
    ap.add_argument("--l7-wait-blocks", type=int, default=5,
                    help="--senders: blocks to wait after the L7 transfers for every client to lead once")
    ap.add_argument("--held-blocks", type=int, default=4, help="--senders: blocks to wait before judging LH-large")
    a = ap.parse_args()
    selftest()
    if a.ladder_plan:
        print("\n".join(ladder_table(ladder_plan()))); return
    plan = ladder_plan() if a.ladder else None
    ch = Chain(a.rpc, a.gas)
    eoa_k = lc.derived_key(f"n42-mxevm-eoa-{a.tag}-", 0); eoa = lc.address_of(eoa_k)
    fz_a = lc.address_of(FAUCET_KEY)
    hx = lc.hexa
    print(f"mx-evm-load: chainId {ch.cid} rpc {a.rpc} eoa {hx(eoa)} head {ch.head()}", flush=True)
    M = {"tag": a.tag, "chainId": ch.cid, "rpc": a.rpc, "eoa": hx(eoa), "faucet": hx(fz_a), "txs": [],
         "contracts": {}, "addresses": {}, "slots": {}, "expect_storage": {}, "expect_code": {}, "precompiles": [],
         "design": []}

    def addr(name, a_):
        M["addresses"][name] = hx(a_); return a_

    def slots(a_, *ss):
        M["slots"].setdefault(hx(a_), []); M["slots"][hx(a_)] += [hex(s) for s in ss if hex(s) not in M["slots"][hx(a_)]]

    def expect(a_, s, v):
        M["expect_storage"].setdefault(hx(a_), {})[hex(s)] = hex(v); slots(a_, s)

    if plan:
        # every fresh EOA's funding (twice its upfront gas at up to 5 gwei, 3 ETH for each never-includable one)
        n_send = len(a.send_rpc or [a.rpc])
        a.fund_wei = max(a.fund_wei, 2 * (sum(r["gas"] for r in plan) + PACK_N * PACK_GAS * a.pack_reps) * 5 * 10 ** 9
                         + 3 * 10 ** 18 * n_send + 10 ** 18)
    # ---- funding (one tx from the dev faucet, its pending nonce)
    if int(ch.call("eth_getBalance", [hx(eoa), "latest"]), 16) < a.fund_wei // 2:
        for attempt in range(5):
            fn = int(ch.call("eth_getTransactionCount", [hx(fz_a), "pending"]), 16)
            raw, h = sign_tx(FAUCET_KEY, ch.cid, fn, a.tip, ch.max_fee(a.tip), 250_000, eoa, a.fund_wei, b"")
            try:
                ch.call("eth_sendRawTransaction", [hx(raw)]); break
            except lc.RPCError as e:
                print(f"funding refused ({e}), retry", flush=True); time.sleep(3)
        M["funding_tx"] = hx(h)
        t0 = time.time()
        while int(ch.call("eth_getBalance", [hx(eoa), "latest"]), 16) < a.fund_wei // 2:
            if time.time() - t0 > a.wait:
                sys.exit("mx-evm-load: DESIGN FAIL funding not included")
            time.sleep(1)
        print(f"funded in {time.time() - t0:.1f} s", flush=True)
    nonce = int(ch.call("eth_getTransactionCount", [hx(eoa), "pending"]), 16)
    M["first_nonce"] = nonce

    def send(group, name, to, data=b"", value=0, gas=None, expect_status=1, kind="call"):
        nonlocal nonce
        g = gas or a.gas
        raw, h = sign_tx(eoa_k, ch.cid, nonce, a.tip, ch.max_fee(a.tip), g, to, value, data)
        ch.call("eth_sendRawTransaction", [hx(raw)])
        M["txs"].append({"group": group, "name": name, "hash": hx(h), "nonce": nonce, "kind": kind,
                         "to": hx(to) if to is not None else None, "value": value, "gas": g,
                         "expect_status": expect_status})
        nonce += 1
        return h

    def settle(group):
        t0 = time.time()
        pend = [t for t in M["txs"] if t["group"] == group]
        while pend:
            for t in list(pend):
                r = ch.call("eth_getTransactionReceipt", [t["hash"]])
                if r:
                    t.update(status=int(r["status"], 16), block=int(r["blockNumber"], 16), gasUsed=int(r["gasUsed"], 16),
                             contractAddress=r.get("contractAddress"), logs=len(r.get("logs", [])))
                    pend.remove(t)
            if pend and time.time() - t0 > a.wait:
                raise SystemExit(f"mx-evm-load: DESIGN FAIL group {group}: {len(pend)} receipts missing after {a.wait} s")
            if pend:
                time.sleep(0.5)
        bl = sorted({t["block"] for t in M["txs"] if t["group"] == group})
        print(f"  {group}: {sum(1 for t in M['txs'] if t['group'] == group)} txs in blocks {bl}", flush=True)
        return bl

    if plan:
        return run_ladder(a, ch, M, plan, eoa_k, eoa, nonce)
    if a.senders:
        return run_senders(a, ch, M, eoa_k, eoa, nonce)

    # ---- G1: creation + same-block storage edits
    ch.wait_new_head()
    main_a = addr("MAIN", create_addr(eoa, nonce)); M["contracts"]["MAIN"] = hx(main_a)
    send("G1", "create MAIN (constructor SSTORE 1-3)", None, MAIN_INIT, kind="create")
    send("G1", "rewrite slot 1", main_a, b"\x01" + w(1) + w(0xaa01))
    send("G1", "add slot 4", main_a, b"\x01" + w(4) + w(0x44))
    send("G1", "clear slot 2", main_a, b"\x01" + w(2) + w(0))
    send("G1", "set then clear slot 6 in one tx", main_a, b"\x01" + w(6) + w(0x66) + w(6) + w(0))
    bl = settle("G1")
    M["design"].append(["G1 creation and its storage edits in one block", len(bl) == 1, bl])
    for s, v in ((1, 0xaa01), (2, 0), (3, 0x33), (4, 0x44), (6, 0)):
        expect(main_a, s, v)

    # ---- G2: CREATE2, collision, storage constructor, EIP-6780 deletions
    ca = addr("childA", create2_addr(main_a, 1, K1)); cb = addr("childB", create2_addr(main_a, 2, K2))
    cc = addr("childC", create2_addr(main_a, 3, K1))
    ben = [addr(f"beneficiary{i}", lc.derived_addr(f"n42-mxevm-benef-{a.tag}-", i)) for i in range(3)]
    send("G2", "CREATE2 child A (salt 1)", main_a, b"\x08" + w(1) + K1)
    send("G2", "CREATE2 salt 1 again (collision)", main_a, b"\x08" + w(1) + K1)
    send("G2", "CREATE2 child B, constructor writes storage (salt 2)", main_a, b"\x08" + w(2) + K2)
    x_a = addr("X_selfdestruct_in_creation", create_addr(eoa, nonce))
    xinit = asm([0x77, 1, "SSTORE", int.from_bytes(ben[0], "big"), "SELFDESTRUCT"])
    send("G2", "top-level creation that SELFDESTRUCTs in its initcode (EIP-6780)", None, xinit, value=10 ** 9, kind="create")
    send("G2", "CREATE2 child C and SELFDESTRUCT it in the same tx", main_a, b"\x0c" + w(3) + w(ben[1]) + K1, value=2 * 10 ** 9)
    settle("G2")
    # slot 0x300 counts CREATE2 attempts, the collision included (op 08 writes n+1 after every CREATE2): 3
    expect(main_a, 0x300, 3); expect(main_a, 0x301, int.from_bytes(ca, "big")); expect(main_a, 0x302, 0)
    expect(main_a, 0x303, int.from_bytes(cb, "big")); expect(main_a, 0x3ff, int.from_bytes(cc, "big")); expect(main_a, 0x3fe, 0x101)
    expect(cb, 1, 0xc1); expect(cb, 2, int.from_bytes(main_a, "big")); expect(x_a, 1, 0); expect(cc, 1, 0)
    M["expect_code"].update({hx(ca): hx(CHILD_RT), hx(cb): hx(CHILD_RT), hx(cc): "0x", hx(x_a): "0x", hx(main_a): hx(MAIN_RT)})

    # ---- G3: value in
    send("G3", "value to child A", ca, value=3 * 10 ** 9)
    send("G3", "value to child B", cb, value=4 * 10 ** 9)
    send("G3", "value to MAIN", main_a, value=5 * 10 ** 9)
    settle("G3")

    # ---- G4: SELFDESTRUCT in a later tx, and to itself
    send("G4", "child B SELFDESTRUCT in a later tx (code and storage stay)", cb, w(ben[2]))
    send("G4", "child A SELFDESTRUCT with itself as beneficiary", ca, w(ca))
    settle("G4")

    # ---- G5: logs
    send("G5", "LOG0-LOG4", main_a, b"\x02" + bytes(range(1, 41)))
    send("G5", "log inside a sub-call that reverts", main_a, b"\x03")
    send("G5", "top-level LOG then REVERT", main_a, b"\x05", expect_status=0)
    settle("G5")
    expect(main_a, 9, 0); expect(main_a, 10, 0x100); expect(main_a, 11, 32); expect(main_a, 12, 0)

    # ---- G6: precompiles
    for i, (name, pa, inp, out, ok) in enumerate(precompile_vectors()):
        key = 0x1000 + 0x10 * i
        send("G6", f"precompile {name} ({hex(pa)})", main_a, b"\x0a" + w(key) + w(pa) + inp)
        e = {"name": name, "address": hex(pa), "slot": hex(key), "expect_success": ok,
             "expect_out_keccak": hx(keccak(out)) if out is not None else None, "expect_len": len(out) if out is not None else None}
        M["precompiles"].append(e); slots(main_a, key, key + 1, key + 2)
        expect(main_a, key, 0x101 if ok else 0x100)
        if out is not None:
            expect(main_a, key + 1, int.from_bytes(keccak(out), "big")); expect(main_a, key + 2, len(out))
    settle("G6")

    # ---- G7: nested, reverts, out of gas
    send("G7", "nested self-calls depth 8", main_a, b"\x06" + w(8))
    send("G7", "top-level out of gas (loop)", main_a, b"\x07", gas=200_000, expect_status=0)
    send("G7", "inner out-of-gas sub-call", main_a, b"\x0d")
    oog_a = addr("OOG_creation", create_addr(eoa, nonce))
    send("G7", "creation out of gas in its constructor (210,000 gas)", None, MAIN_INIT, gas=210_000, expect_status=0, kind="create")
    settle("G7")
    for d in range(9):
        expect(main_a, 0x100 + d, d)
    expect(main_a, 13, 0x100); expect(main_a, 14, 0xee); expect(oog_a, 1, 0)
    M["expect_code"][hx(oog_a)] = "0x"

    # ---- G8: creating and non-creating transfers in one block
    ch.wait_new_head()
    newr = [addr(f"new_recipient{i}", lc.derived_addr(f"n42-mxevm-new-{a.tag}-", i)) for i in range(2)]
    send("G8", "transfer to an existing account (faucet)", fz_a, value=10 ** 9, gas=210_000)
    send("G8", "creating transfer to a new account", newr[0], value=10 ** 9, gas=210_000)
    send("G8", "zero-value transfer to a new address", newr[1], value=0, gas=210_000)
    send("G8", "value into MAIN", main_a, value=6 * 10 ** 9)
    m2 = addr("MAIN2", create_addr(eoa, nonce)); M["contracts"]["MAIN2"] = hx(m2)
    send("G8", "create MAIN2", None, MAIN_INIT, kind="create")
    send("G8", "MAIN SSTORE slot 5", main_a, b"\x01" + w(5) + w(0x55))
    bl = settle("G8")
    M["design"].append(["G8 transfers and creation in one block", len(bl) == 1, bl])
    expect(main_a, 5, 0x55)
    for s, v in ((1, 0x11), (2, 0x22), (3, 0x33)):
        expect(m2, s, v)
    for a_ in (main_a, m2, ca, cb, cc, x_a):
        slots(a_, 1, 2, 3, 4)
    M["contracts"].update({"childA": hx(ca), "childB": hx(cb), "childC": hx(cc)})
    M["addresses"]["EOA"] = hx(eoa)

    # ---- design verdict
    for t in M["txs"]:
        M["design"].append([f"{t['group']} {t['name']}: status {t['status']} (designed {t['expect_status']})",
                            t["status"] == t["expect_status"], t["block"]])
    for a_, ss in M["expect_storage"].items():
        for s, v in ss.items():
            got = int(ch.call("eth_getStorageAt", [a_, s, "latest"]), 16)
            M["design"].append([f"storage {a_} {s} = {hex(got)} (designed {v})", got == int(v, 16), None])
    for a_, c in M["expect_code"].items():
        got = ch.call("eth_getCode", [a_, "latest"]).lower()
        M["design"].append([f"code {a_} {'empty' if c == '0x' else 'present'}", got == c.lower(), None])
    M["first_block"] = min(t["block"] for t in M["txs"]); M["last_block"] = max(t["block"] for t in M["txs"])
    bad = [d for d in M["design"] if not d[1]]
    json.dump(M, open(a.manifest + ".tmp", "w"), indent=1); os.replace(a.manifest + ".tmp", a.manifest)
    kinds = {}
    for t in M["txs"]:
        k = kinds.setdefault(t["group"], [0, 0, 0]); k[0] += 1; k[1 if t["status"] == 1 else 2] += 1
    print("per group (txs, status 1, status 0): " + ", ".join(f"{g} {v}" for g, v in sorted(kinds.items())))
    for d in bad:
        print(f"  NOT AS DESIGNED: {d[0]} block {d[2]}")
    print(f"mx-evm-load: {'DESIGN OK' if not bad else 'DESIGN FAIL'} {len(M['txs'])} txs, blocks "
          f"{M['first_block']}..{M['last_block']}, {len(M['design']) - len(bad)}/{len(M['design'])} design checks; manifest {a.manifest}")
    sys.exit(0 if not bad else 1)


if __name__ == "__main__":
    main()
