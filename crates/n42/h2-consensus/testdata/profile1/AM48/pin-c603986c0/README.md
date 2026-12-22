# AM48 step 3: consensus state written by the production pin c603986c0

The three consensus state files of a profile-1 member (`h2_validator` index 1) of a fresh
4-validator test chain (chain id 4375, genesis
`0x01c7c6d123c7c606cc3e4967f686f5c06bf2049f55f49ded79ef8fad7f52d839`, H2-v4 signing),
written by the pin binary c603986c0 and copied byte for byte (`sha256sum -c SHA256SUMS`).
The member was SIGKILLed 0.2 ms after it logged its CommitVote release for view 93,
before the Decide of view 93 (AM48 step-3 mini-cell, scenario c).

- `consensus-checkpoint.json`: view 93, lock 92, committed 92, lvv 92, lcvv 92, c 0.
- `vote-log.bin`: vote 93, commit vote 93, lock QC of view 93, entry view 93.
- `vote-floor.bin`: floor 0 (the member's first start).

Loaded state: view 93, lock 93 (from the vote log), committed 92, lvv 93, lcvv 93, so L = V
and C is absent for view 93. No key or seed material is included; the AM35 block journal
(block bodies) is left out. Test: `crates/n42/h2-node/tests/am48_pin_fixture.rs`.
