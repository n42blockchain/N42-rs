# evm2 inspectors prestate compatibility repair

Base: evm2-inspectors 1.0.0 from crates.io (sha256 of the .crate
798151ffea08880cbdef54b9d72cfe78936e0482ce74b60793c4384d96d71e3e), the version reth
v2.12.1 depends on; `Cargo.toml` is the published one without tests and dev-dependencies.
Upstream licenses retained. Until reth v2.11.0 the base was git revision 66687c18.

Patch (`N42-PATCH.diff`): the DebugInspector default prestate includes the block
beneficiary from the pre-execution database when fee-disabled call execution
(`debug_traceCall`) never touched it, unless it was empty before execution
(the rule the builder applies to every account). Traced storage, modified
accounts, diff mode and disableCode behaviour are unchanged. No execution
state, signatures, wire format, or QMDB commitment is changed.

The raw struct log frame writes its three gas totals as alloy-rpc-types-trace 2.9
does (`regularGasUsed`, numbers), so both modes give one JSON.

This carries the repair that lived in `revm-inspectors-0.44.3` (reth <= v2.8.1)
over to evm2's inspectors, where the same omission exists
(`geth_prestate_pre_traces` lists only the accounts in the pending state).

Reference: Geth OnTxStart explicitly looks up env.Coinbase:
https://github.com/ethereum/go-ethereum/blob/master/eth/tracers/native/prestate.go
Remove this replacement when the maintained dependency provides the same behavior.
