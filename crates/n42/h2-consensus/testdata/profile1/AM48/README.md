# AM48 vote-order vectors (DRAFT)

`vote_order.json` is the shared cross-client table for AM48 1.5a, 5a' and 5b
(draft 3), copied byte for byte; check it with `sha256sum -c SHA256SUMS`.
It becomes final with AM48.

- 'signs' means a NEW signature. Re-sending an already journalled vote of the same view and block after a restart is not covered by these rows and stays allowed.
- restart rows: a row with lock_verifies / committed_verifies names whether that QC re-verifies; re-verification happens only when it would move the view (5b repair). restart_view null = refuse to start.
- views are abstract; no BLS; each client maps a row to its own watermark and restore API.

Rust runners: `crates/n42/h2-node/tests/am48_vote_order_vectors.rs`.
