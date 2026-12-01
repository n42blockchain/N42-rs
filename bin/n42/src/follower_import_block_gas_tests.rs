// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The block gas rule as it stands today: the leader's builder against the
//! follower's pre-vote includability check, and both against execution.
//!
//! Under deferred execution (`docs/PHASE_D_DEFERRED_EXECUTION.md` section 4,
//! made a Profile-1 vote rule by AM19) a follower checks before it votes that
//! the block's *declared* gas limits sum to at most the header's gas limit;
//! the executor (EIP-8037 on an Amsterdam chain) admits a transaction on the
//! gas the block has *used* so far, per dimension. These tests pin what the
//! code does TODAY (names start `current_rule_`); they change no rule.
//!
//! - the builder: `n42_engine_types::build_harness::build`, which runs the
//!   node's `default_n42_payload` (the serial path, the one a Profile-1
//!   leader runs: `N42_PARALLEL_BUILD` is refused there);
//! - the follower's check: [`check_includable`] (the direct import's check,
//!   `import_foreign_block`);
//! - execution: the node's block executor (`N42EvmConfig`), what the engine
//!   runs on `newPayload`.
//!
//! The chain is native, gov5's Amsterdam execution from genesis
//! (`glamsterdamTime: 0`, what Profile-1's `amsterdamTime: 0` maps to, AM1),
//! deferred execution for the built block, 480M gas: Profile 1's execution
//! rules.

use super::*;
use alloy_consensus::{SignableTransaction as _, TxEip1559};
use alloy_primitives::{Bytes, TxKind, U256};
use alloy_signer::SignerSync as _;
use alloy_signer_local::PrivateKeySigner;
use evm2::SpecId;
use n42_engine_types::build_harness::{self, HarnessAccount, HarnessBuild};
use reth_evm::{execute::Executor as _, ConfigureEvm as _};
use reth_primitives_traits::SealedBlock;
use reth_provider::test_utils::{ExtendedAccount, MockEthProvider};
use std::sync::Arc;

const CHAIN_ID: u64 = 1143;
const GAS_LIMIT: u64 = 480_000_000;
const BASE_FEE: u64 = 1_000_000_000;
const FEE_CAP: u128 = 10_000_000_000;
const TIMESTAMP: u64 = 1_800_000_000;

/// A native chain with gov5's Amsterdam execution from genesis and deferred
/// execution from the built block on (the parent is the last block before
/// the fork, so its header carries its own execution fields, which the
/// builder stamps without an executed-result store).
fn chain() -> Arc<reth_chainspec::ChainSpec> {
    let json = format!(
        r#"{{"config":{{"chainId":{CHAIN_ID},"homesteadBlock":0,"eip150Block":0,"eip155Block":0,"eip158Block":0,"byzantiumBlock":0,"constantinopleBlock":0,"petersburgBlock":0,"istanbulBlock":0,"berlinBlock":0,"londonBlock":0,"mergeNetsplitBlock":0,"terminalTotalDifficulty":0,"terminalTotalDifficultyPassed":true,"shanghaiTime":0,"cancunTime":0,"pragueTime":0,"osakaTime":0,"glamsterdamTime":0,"deferredExecutionTime":{TIMESTAMP},"consensus":"hotstuff"}},"alloc":{{}}}}"#
    );
    let genesis: alloy_genesis::Genesis = serde_json::from_str(&json).expect("genesis");
    Arc::new(reth_chainspec::ChainSpec::from_genesis(genesis))
}

/// A deterministic key and its address.
fn key(i: u64) -> PrivateKeySigner {
    let mut bytes = [0u8; 32];
    bytes[24..].copy_from_slice(&(i + 1).to_be_bytes());
    bytes[0] = 0x42;
    PrivateKeySigner::from_bytes(&bytes.into()).expect("key")
}

/// A signed 1559 transaction.
#[allow(clippy::too_many_arguments)]
fn signed(
    signer: &PrivateKeySigner,
    chain_id: u64,
    nonce: u64,
    gas_limit: u64,
    fee_cap: u128,
    tip: u128,
    to: TxKind,
    value: U256,
    input: Bytes,
) -> (Address, TransactionSigned) {
    let tx = TxEip1559 {
        chain_id,
        nonce,
        gas_limit,
        max_fee_per_gas: fee_cap,
        max_priority_fee_per_gas: tip,
        to,
        value,
        input,
        access_list: Default::default(),
    };
    let signature = signer.sign_hash_sync(&tx.signature_hash()).expect("sign");
    let envelope = TransactionSigned::from(reth_ethereum_primitives::TransactionSigned::from(tx.into_signed(signature)));
    (signer.address(), envelope)
}

/// A plain transfer of 1 wei to `to`.
fn transfer(signer: &PrivateKeySigner, nonce: u64, gas_limit: u64, to: Address) -> (Address, TransactionSigned) {
    signed(signer, CHAIN_ID, nonce, gas_limit, FEE_CAP, 1_000_000_000, TxKind::Call(to), U256::from(1), Bytes::new())
}

/// gov5's deploy-size probe: initcode `62 <N, 3 bytes> 5f f3` (PUSH3 N,
/// PUSH0, RETURN) deploys N zero bytes.
fn deploy_initcode(n: u32) -> Bytes {
    let b = n.to_be_bytes();
    Bytes::from(vec![0x62, b[1], b[2], b[3], 0x5f, 0xf3])
}

/// A create of `initcode`.
fn create(signer: &PrivateKeySigner, nonce: u64, gas_limit: u64, initcode: Bytes) -> (Address, TransactionSigned) {
    signed(signer, CHAIN_ID, nonce, gas_limit, FEE_CAP, 1_000_000_000, TxKind::Create, U256::ZERO, initcode)
}

/// A funding transfer's gas limit: under EIP-8037 a transfer that creates
/// its recipient pays new-account state gas on top of 21,000 (~205k).
const FUND_GAS: u64 = 300_000;

const RICH: u128 = 1_000_000_000_000_000_000_000_000; // 10^24 wei

fn rich(address: Address) -> HarnessAccount {
    HarnessAccount { address, nonce: 0, balance: U256::from(RICH), code: None }
}

/// The builder's block over `accounts` from `txs`, in pool order.
fn build(accounts: &[HarnessAccount], txs: Vec<(Address, TransactionSigned)>) -> RecoveredBlock<Block> {
    build_harness::build(HarnessBuild { spec: chain(), gas_limit: GAS_LIMIT, base_fee: BASE_FEE, timestamp: TIMESTAMP, accounts, txs })
}

/// The follower's state provider over `accounts`.
fn follower_state(accounts: &[HarnessAccount]) -> MockEthProvider<n42_tx_types::N42Primitives> {
    let mock = MockEthProvider::<n42_tx_types::N42Primitives>::new();
    for account in accounts {
        let mut extended = ExtendedAccount::new(account.nonce, account.balance);
        if let Some(code) = &account.code {
            extended = extended.with_bytecode(code.clone());
        }
        mock.add_account(account.address, extended);
    }
    mock
}

/// The follower's pre-vote check on `block`, as `import_foreign_block` runs
/// it on this chain (the intrinsic gas under Amsterdam, `spec_for_intrinsic_gas`).
fn follower_check(accounts: &[HarnessAccount], block: &RecoveredBlock<Block>) -> Result<(), String> {
    let spec = spec_for_intrinsic_gas(&*chain(), block.header().timestamp);
    assert_eq!(spec, SpecId::AMSTERDAM, "the check runs under Amsterdam on this chain");
    check_includable(&follower_state(accounts), B256::random(), None, block, CHAIN_ID, spec)
}

/// The block's execution by the node's executor over `accounts` (what the
/// engine runs for `newPayload`): its gas used, or why it fails.
fn execute(accounts: &[HarnessAccount], block: &RecoveredBlock<Block>) -> Result<u64, String> {
    let mut db = evm2::evm::CacheDB::new(evm2::evm::EmptyDB::default());
    for account in accounts {
        let mut info = evm2::evm::AccountInfo { nonce: account.nonce, balance: account.balance, ..Default::default() };
        if let Some(code) = &account.code {
            info = info.with_code(evm2::bytecode::Bytecode::new_raw(code.clone()));
        }
        db.insert_account_info(&account.address, info);
    }
    let config = n42_engine_types::N42EvmConfig::new(Arc::new(n42_header::N42ChainSpec::from((*chain()).clone())));
    config.executor(db).execute(block).map(|output| output.gas_used).map_err(|err| err.to_string())
}

/// `template`'s header over `txs`: the block another client's builder made
/// from the same pool (gov5 packs by the gas used), for the follower's
/// check and the executor to judge. The header's own fields are not
/// re-derived; neither the check nor the executor reads them.
fn foreign_block(template: &RecoveredBlock<Block>, txs: &[(Address, TransactionSigned)]) -> RecoveredBlock<Block> {
    let body = n42_tx_types::BlockBody {
        transactions: txs.iter().map(|(_, tx)| tx.clone()).collect(),
        ommers: Vec::new(),
        withdrawals: template.body().withdrawals.clone(),
    };
    let senders = txs.iter().map(|(sender, _)| *sender).collect();
    RecoveredBlock::new_sealed(SealedBlock::new_unhashed(Block { header: template.header().clone(), body }), senders)
}

/// Every built transaction's sender, recovered from its signature, is the
/// sender the block names (the follower recovers senders before the check).
fn assert_senders_recover(block: &RecoveredBlock<Block>) {
    let recovered = block.clone_sealed_block().try_recover().expect("every signature recovers");
    assert_eq!(recovered.senders(), block.senders(), "recovered senders");
}

fn gas_limits(block: &RecoveredBlock<Block>) -> Vec<u64> {
    block.body().transactions.iter().map(alloy_consensus::Transaction::gas_limit).collect()
}

// --- case (a): three plain transfers declaring 170M each --------------------

/// (a) Three transfers of three senders, gas limit 170M each, 21,000 used
/// each. The rs builder takes two (340M declared; a third would declare
/// 510M > 480M) and its own check passes the block; gov5's block of all three
/// (63,000 used) is refused by the rs check ("gas limits sum to 510000000")
/// and executes under the executor's EIP-8037 rule.
#[test]
fn current_rule_case_a_three_170m_transfers() {
    let senders: Vec<_> = (0..3).map(key).collect();
    let to = Address::repeat_byte(0xaa);
    let mut accounts: Vec<_> = senders.iter().map(|k| rich(k.address())).collect();
    accounts.push(HarnessAccount { address: to, nonce: 0, balance: U256::from(1), code: None });
    let txs: Vec<_> = senders.iter().map(|k| transfer(k, 0, 170_000_000, to)).collect();

    let built = build(&accounts, txs.clone());
    assert_eq!(gas_limits(&built), vec![170_000_000; 2], "the rs leader builds two of the three");
    assert_senders_recover(&built);
    assert_eq!(follower_check(&accounts, &built), Ok(()), "the rs follower passes the rs block");
    assert_eq!(execute(&accounts, &built), Ok(42_000));

    let gov5 = foreign_block(&built, &txs);
    assert_eq!(
        follower_check(&accounts, &gov5),
        Err("gas limits sum to 510000000, over the block's 480000000".to_owned()),
        "the rs follower's check refuses gov5's block"
    );
    assert_eq!(execute(&accounts, &gov5), Ok(63_000), "the executor (newPayload) imports gov5's block");
}

// --- case (b): five 65,536-byte deploys declaring 200M each -----------------

/// (b) Five creates of five senders, gas limit 200M each, each deploying
/// 65,536 zero bytes. The rs builder takes two (400M declared); gov5's block
/// of three is refused by the rs check (600M declared) and executes (the
/// state dimension holds 3 x ~100.45M; the third create's 200M fits the
/// 480M less the first two's state gas).
#[test]
fn current_rule_case_b_five_64k_deploys_at_200m() {
    let senders: Vec<_> = (10..15).map(key).collect();
    let accounts: Vec<_> = senders.iter().map(|k| rich(k.address())).collect();
    let txs: Vec<_> = senders.iter().map(|k| create(k, 0, 200_000_000, deploy_initcode(65_536))).collect();

    let built = build(&accounts, txs.clone());
    assert_eq!(gas_limits(&built), vec![200_000_000; 2], "the rs leader builds two of the five");
    assert_senders_recover(&built);
    assert_eq!(follower_check(&accounts, &built), Ok(()), "the rs follower passes the rs block");
    let rs_used = execute(&accounts, &built).expect("the rs block executes");

    let gov5 = foreign_block(&built, &txs[..3]);
    assert_eq!(
        follower_check(&accounts, &gov5),
        Err("gas limits sum to 600000000, over the block's 480000000".to_owned()),
        "the rs follower's check refuses gov5's block"
    );
    let gov5_used = execute(&accounts, &gov5).expect("the executor (newPayload) imports gov5's block");
    // EIP-8037: the block's gas used is max(regular, state); the state
    // dimension of two vs three deploys.
    assert!(gov5_used > rs_used, "three deploys use more than two: {gov5_used} vs {rs_used}");
    assert!(gov5_used <= GAS_LIMIT, "{gov5_used}");

    // A fourth create does not fit the executor's state dimension either
    // (3 x ~100.45M state gas leaves < 200M): the executor refuses it.
    let four = foreign_block(&built, &txs[..4]);
    let refused = execute(&accounts, &four).expect_err("four do not execute");
    assert!(refused.contains("gas limit") || refused.contains("available"), "{refused}");
}

// --- case (c): one transfer declaring exactly 480M, then others ------------

/// (c) A transfer declaring exactly the block's 480M, then two ordinary
/// transfers of other senders. The rs builder takes the 480M one alone (the
/// declared budget is then spent); gov5's block of all three is refused by
/// the rs check and executes.
#[test]
fn current_rule_case_c_one_480m_transfer_then_others() {
    let senders: Vec<_> = (20..23).map(key).collect();
    let to = Address::repeat_byte(0xcc);
    let mut accounts: Vec<_> = senders.iter().map(|k| rich(k.address())).collect();
    accounts.push(HarnessAccount { address: to, nonce: 0, balance: U256::from(1), code: None });
    let txs = vec![
        transfer(&senders[0], 0, GAS_LIMIT, to),
        transfer(&senders[1], 0, 21_000, to),
        transfer(&senders[2], 0, 21_000, to),
    ];

    let built = build(&accounts, txs.clone());
    assert_eq!(gas_limits(&built), vec![GAS_LIMIT], "the rs leader builds the 480M transfer alone");
    assert_eq!(follower_check(&accounts, &built), Ok(()));
    assert_eq!(execute(&accounts, &built), Ok(21_000));

    let gov5 = foreign_block(&built, &txs);
    assert_eq!(
        follower_check(&accounts, &gov5),
        Err("gas limits sum to 480042000, over the block's 480000000".to_owned()),
        "the rs follower's check refuses gov5's block"
    );
    assert_eq!(execute(&accounts, &gov5), Ok(63_000), "the executor (newPayload) imports gov5's block");
}

// --- the property: whatever the rs builder builds, its own check passes -----

/// A xorshift64 generator: fixed seed, no dependency.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    fn chance(&mut self, percent: u64) -> bool {
        self.below(100) < percent
    }
}

/// One random pool: a handful of senders with balances near what their
/// transactions might cost, nonces with gaps, duplicates and stale ones,
/// gas limits from below the intrinsic to the whole block, fee caps under
/// the base fee and tips over the cap, foreign chain ids, calldata, small
/// creates and 64 KiB deploys; plus the shapes listed at its end.
fn random_pool(rng: &mut Rng, case: u64) -> (Vec<HarnessAccount>, Vec<(Address, TransactionSigned)>) {
    let sender_count = 1 + rng.below(6);
    let keys: Vec<_> = (0..sender_count).map(|i| key(1_000 + case * 16 + i)).collect();
    let recipients = [Address::repeat_byte(0x11), Address::repeat_byte(0x12), Address::repeat_byte(0x13)];
    let mut accounts = Vec::new();
    for k in &keys {
        // Balances from nothing to "a few 170M worst cases".
        let balance = match rng.below(5) {
            0 => U256::ZERO,
            1 => U256::from(rng.below(1_000_000) as u128 * 1_000_000_000_000),
            2 => U256::from(FEE_CAP) * U256::from(21_000u64) * U256::from(1 + rng.below(4)) + U256::from(rng.below(3)),
            3 => U256::from(FEE_CAP) * U256::from(170_000_000u64) * U256::from(1 + rng.below(3)) + U256::from(rng.below(3)),
            _ => U256::from(RICH),
        };
        let nonce = if rng.chance(15) { rng.below(3) } else { 0 };
        accounts.push(HarnessAccount { address: k.address(), nonce, balance, code: None });
    }
    // An existing recipient (one is left empty: EIP-8037 new-account state gas).
    accounts.push(HarnessAccount { address: recipients[0], nonce: 0, balance: U256::from(1), code: None });
    accounts.push(HarnessAccount { address: recipients[1], nonce: 0, balance: U256::from(1), code: None });

    let tx_count = 1 + rng.below(14);
    let mut next_nonce: Vec<u64> = accounts.iter().take(keys.len()).map(|a| a.nonce).collect();
    let mut txs = Vec::new();
    for _ in 0..tx_count {
        let s = rng.below(keys.len() as u64) as usize;
        let nonce = match rng.below(10) {
            0 => next_nonce[s] + 1 + rng.below(2), // a gap
            1 => next_nonce[s].saturating_sub(1),  // a duplicate or a stale one
            _ => {
                next_nonce[s] += 1;
                next_nonce[s] - 1
            }
        };
        let gas_limit = match rng.below(9) {
            0 => 21_000,
            1 => 20_999,
            2 => 21_000 + rng.below(200_000),
            3 => 100_000_000 + rng.below(100_000_000),
            4 => 170_000_000,
            5 => 200_000_000,
            6 => GAS_LIMIT,
            7 => GAS_LIMIT + 1,
            _ => 1_000_000 + rng.below(30_000_000),
        };
        let fee_cap = match rng.below(12) {
            0 => u128::from(BASE_FEE) - 1,
            _ => FEE_CAP,
        };
        let tip = match rng.below(12) {
            0 => fee_cap + 1,
            _ => 1_000_000_000,
        };
        let chain_id = if rng.chance(4) { CHAIN_ID + 1 } else { CHAIN_ID };
        let value = U256::from(match rng.below(4) {
            0 => 0u128,
            1 => 1,
            2 => u128::from(rng.below(1_000_000)) * 1_000_000_000_000,
            _ => 1_000_000_000_000_000_000,
        });
        let (to, input) = match rng.below(8) {
            0 => (TxKind::Create, deploy_initcode(65_536)),
            1 => (TxKind::Create, deploy_initcode(rng.below(64) as u32)),
            2 => (TxKind::Call(recipients[2]), Bytes::new()), // creates its recipient
            3 => (TxKind::Call(recipients[0]), Bytes::from(vec![0xab; 1 + rng.below(300) as usize])),
            4 => (TxKind::Call(recipients[0]), Bytes::from(vec![0u8; 1 + rng.below(64) as usize])),
            _ => (TxKind::Call(recipients[rng.below(2) as usize]), Bytes::new()),
        };
        txs.push(signed(&keys[s], chain_id, nonce, gas_limit, fee_cap, tip, to, value, input));
    }

    // The shapes the includability rule is known to split on, each inserted
    // at random positions (a pair keeps its order):
    // - a sender funded for 1.5 of its two transfers' worst case;
    // - a fund-then-spend pair: a rich sender funds a fresh account, which
    //   then spends what it received;
    // - a sender delegated by EIP-7702 (code 0xef0100 || address);
    // - a sender with real code (EIP-3607).
    let mut insert_pair = |rng: &mut Rng, txs: &mut Vec<(Address, TransactionSigned)>, first, second: Option<_>| {
        let at = rng.below(txs.len() as u64 + 1) as usize;
        txs.insert(at, first);
        if let Some(second) = second {
            let later = at + 1 + rng.below((txs.len() - at) as u64) as usize;
            txs.insert(later, second);
        }
    };
    let base = 900_000 + case * 16;
    if rng.chance(35) {
        let k = key(base);
        accounts.push(HarnessAccount { address: k.address(), nonce: 0, balance: worst_transfer() * U256::from(3) / U256::from(2), code: None });
        insert_pair(rng, &mut txs, transfer(&k, 0, 21_000, recipients[0]), Some(transfer(&k, 1, 21_000, recipients[0])));
    }
    if rng.chance(35) {
        let (funder, fresh) = (key(base + 1), key(base + 2));
        accounts.push(rich(funder.address()));
        let fund = signed(&funder, CHAIN_ID, 0, FUND_GAS, FEE_CAP, 1_000_000_000, TxKind::Call(fresh.address()), U256::from(10u128.pow(18)), Bytes::new());
        insert_pair(rng, &mut txs, fund, Some(transfer(&fresh, 0, 21_000, recipients[0])));
    }
    if rng.chance(35) {
        let k = key(base + 3);
        accounts.push(HarnessAccount { address: k.address(), nonce: 0, balance: U256::from(RICH), code: Some(delegation(recipients[0])) });
        let second = rng.chance(50).then(|| transfer(&k, 1, 21_000, recipients[1]));
        insert_pair(rng, &mut txs, transfer(&k, 0, 21_000, recipients[1]), second);
    }
    if rng.chance(20) {
        let k = key(base + 4);
        accounts.push(HarnessAccount { address: k.address(), nonce: 0, balance: U256::from(RICH), code: Some(Bytes::from_static(&[0x00])) });
        insert_pair(rng, &mut txs, transfer(&k, 0, 21_000, recipients[1]), None);
    }
    (accounts, txs)
}

/// EIP-7702's delegation designator to `target`.
fn delegation(target: Address) -> Bytes {
    let mut code = vec![0xef, 0x01, 0x00];
    code.extend_from_slice(target.as_slice());
    Bytes::from(code)
}

/// The worst case of one [`transfer`] of 21,000 gas: 21,000 x fee cap + 1.
fn worst_transfer() -> U256 {
    U256::from(21_000u128 * FEE_CAP + 1)
}

/// The property, seed 0x5eed_b10c, 1,000 pools: every block the rs builder
/// builds (the serial path, Profile 1's) recovers its senders, passes the rs
/// follower's pre-vote check, and executes. Pools mix every includability
/// condition (senders, nonce order, worst-case balance, intrinsic gas,
/// declared gas past 480M, fees, chain id, creates), senders funded for 1.5
/// of their worst case, fund-then-spend pairs, 7702-delegated senders and
/// senders with code. 0x50 is not in Profile 1
/// (A11) and not generated.
#[test]
fn current_rule_every_rs_built_block_passes_the_rs_pre_vote_check() {
    let mut rng = Rng(0x5eed_b10c);
    let mut nonempty = 0usize;
    let mut declared_over_used = 0usize;
    let mut included = 0usize;
    let mut offered = 0usize;
    let mut creates = 0usize;
    const POOLS: u64 = 1_000;
    for case in 0..POOLS {
        let (accounts, txs) = random_pool(&mut rng, case);
        let block = build(&accounts, txs.clone());
        assert_senders_recover(&block);
        if let Err(err) = follower_check(&accounts, &block) {
            panic!("case {case}: the rs check refuses the rs block: {err}\naccounts {accounts:?}\npool {txs:?}\nbuilt {:?}", block.body().transactions);
        }
        let used = execute(&accounts, &block).unwrap_or_else(|err| panic!("case {case}: the rs block does not execute: {err}"));
        let declared: u64 = gas_limits(&block).iter().sum();
        assert!(declared <= GAS_LIMIT, "case {case}: declared {declared}");
        if !block.body().transactions.is_empty() {
            nonempty += 1;
        }
        offered += txs.len();
        included += block.body().transactions.len();
        creates += block.body().transactions.iter().filter(|tx| alloy_consensus::Transaction::kind(*tx).is_create()).count();
        if declared > used * 2 {
            declared_over_used += 1;
        }
    }
    eprintln!(
        "{POOLS} pools: {nonempty} nonempty blocks, {included} of {offered} offered transactions built, {creates} creates, \
         {declared_over_used} blocks declaring over twice their gas used"
    );
    // The pools are not degenerate: many builds include something, many
    // declare far more than they use, and creates are among what is built.
    assert!(nonempty > 400, "{nonempty} nonempty blocks");
    assert!(declared_over_used > 100, "{declared_over_used} blocks declaring over twice their gas used");
    assert!(creates > 50, "{creates} creates built");
}

// --- senders with code ------------------------------------------------------

/// A sender delegated by EIP-7702 (code `0xef0100 || address`): execution
/// lets it originate (EIP-3607 exempts the designator), the rs builder
/// builds its transaction, and the rs pre-vote check passes the block (the
/// check reads no code). gov5's check refuses any sender with code.
#[test]
fn current_rule_a_delegated_sender_is_built_and_passes_the_check() {
    let k = key(500);
    let to = Address::repeat_byte(0x51);
    let accounts = vec![
        HarnessAccount { address: k.address(), nonce: 0, balance: U256::from(RICH), code: Some(delegation(to)) },
        HarnessAccount { address: to, nonce: 0, balance: U256::from(1), code: None },
    ];
    let built = build(&accounts, vec![transfer(&k, 0, 21_000, to)]);
    assert_eq!(built.senders(), &[k.address()], "the rs leader builds the delegated sender's transfer");
    assert_eq!(follower_check(&accounts, &built), Ok(()), "the rs check passes it");
    assert_eq!(execute(&accounts, &built), Ok(21_000), "and it executes");
}

/// A sender with real code (not a delegation): the rs builder leaves its
/// transaction out (execution refuses it, EIP-3607), but the rs pre-vote
/// check passes a block that carries it (the check reads no code) and the
/// executor then refuses that block.
#[test]
fn current_rule_a_sender_with_code_is_not_built_but_passes_the_check() {
    let k = key(501);
    let other = key(502);
    let to = Address::repeat_byte(0x52);
    let accounts = vec![
        HarnessAccount { address: k.address(), nonce: 0, balance: U256::from(RICH), code: Some(Bytes::from_static(&[0x00])) },
        rich(other.address()),
        HarnessAccount { address: to, nonce: 0, balance: U256::from(1), code: None },
    ];
    let txs = vec![transfer(&k, 0, 21_000, to), transfer(&other, 0, 21_000, to)];
    let built = build(&accounts, txs.clone());
    assert_eq!(built.senders(), &[other.address()], "the rs leader leaves the code sender out");
    assert_eq!(follower_check(&accounts, &built), Ok(()));

    let foreign = foreign_block(&built, &txs);
    assert_eq!(follower_check(&accounts, &foreign), Ok(()), "the rs check passes a block with a code sender");
    let refused = execute(&accounts, &foreign).expect_err("the executor refuses it");
    assert!(refused.to_lowercase().contains("code"), "{refused}");
}

// --- worst-case balance -------------------------------------------------------

/// A sender funded for 1.5 of two transfers' worst case (each 21,000 x fee
/// cap + 1 against its PARENT balance): the rs builder builds one; a block
/// of both is refused by the rs check, and executes (each pays its effective
/// price, far below the fee cap).
#[test]
fn current_rule_a_sender_funded_for_one_and_a_half_gets_one_transfer() {
    let k = key(510);
    let to = Address::repeat_byte(0x53);
    let balance = worst_transfer() * U256::from(3) / U256::from(2);
    let accounts = vec![
        HarnessAccount { address: k.address(), nonce: 0, balance, code: None },
        HarnessAccount { address: to, nonce: 0, balance: U256::from(1), code: None },
    ];
    let txs = vec![transfer(&k, 0, 21_000, to), transfer(&k, 1, 21_000, to)];
    let built = build(&accounts, txs.clone());
    assert_eq!(built.body().transactions.len(), 1, "the rs leader builds one");
    assert_eq!(follower_check(&accounts, &built), Ok(()));

    let both = foreign_block(&built, &txs);
    let refused = follower_check(&accounts, &both).expect_err("the rs check refuses both");
    assert_eq!(refused, format!("{}: 2 transactions cost {} of a balance of {balance}", k.address(), worst_transfer() * U256::from(2)));
    assert_eq!(execute(&accounts, &both), Ok(42_000), "the executor runs both");
}

/// Fund then spend: a rich sender sends 1 ETH to a fresh account, which then
/// spends from it in the same block. Neither the rs builder nor the rs check
/// counts a credit received earlier in the block: the builder's ledger opens
/// the fresh sender at its parent balance (0) and leaves its transfer out;
/// the rs check refuses a block of both; execution would run both.
#[test]
fn current_rule_fund_then_spend_does_not_pack_into_one_block() {
    let (funder, fresh) = (key(520), key(521));
    let to = Address::repeat_byte(0x54);
    let accounts = vec![rich(funder.address()), HarnessAccount { address: to, nonce: 0, balance: U256::from(1), code: None }];
    let fund = signed(&funder, CHAIN_ID, 0, FUND_GAS, FEE_CAP, 1_000_000_000, TxKind::Call(fresh.address()), U256::from(10u128.pow(18)), Bytes::new());
    let txs = vec![fund, transfer(&fresh, 0, 21_000, to)];
    let built = build(&accounts, txs.clone());
    assert_eq!(built.senders(), &[funder.address()], "the rs leader builds the funding alone");
    assert_eq!(follower_check(&accounts, &built), Ok(()));

    let both = foreign_block(&built, &txs);
    let refused = follower_check(&accounts, &both).expect_err("the rs check refuses the spend");
    assert_eq!(refused, format!("{}: 1 transactions cost {} of a balance of 0", fresh.address(), worst_transfer()));
    execute(&accounts, &both).expect("the executor runs both");
}

/// Boundary pins for credits received in the block (rs counts none, in the
/// builder or the check): a fresh account B whose PARENT balance is `parent`
/// receives `credit` from a rich funder, and spends one 21,000 transfer
/// (worst case [`worst_transfer`]), the spend before or after the funding.
/// Returns (what the rs builder built, by sender; the rs check on the block
/// of both, in the given order).
fn credit_case(seed: u64, parent: U256, credit: U256, spend_first: bool) -> (Vec<Address>, Result<(), String>, Address) {
    let (funder, fresh) = (key(seed), key(seed + 1));
    let to = Address::repeat_byte(0x55);
    let mut accounts = vec![rich(funder.address()), HarnessAccount { address: to, nonce: 0, balance: U256::from(1), code: None }];
    if parent > U256::ZERO {
        accounts.push(HarnessAccount { address: fresh.address(), nonce: 0, balance: parent, code: None });
    }
    let fund = signed(&funder, CHAIN_ID, 0, FUND_GAS, FEE_CAP, 1_000_000_000, TxKind::Call(fresh.address()), credit, Bytes::new());
    let spend = transfer(&fresh, 0, 21_000, to);
    let txs = if spend_first { vec![spend, fund] } else { vec![fund, spend] };
    let built = build(&accounts, txs.clone());
    let both = foreign_block(&built, &txs);
    (built.senders().to_vec(), follower_check(&accounts, &both), fresh.address())
}

/// Funded exactly to its worst case by a credit BEFORE its spend (parent 0,
/// credit = worst case): gov5's and n42-26's corrected rule (parent balance
/// plus credits before the sender's first transaction) would include it;
/// rs today refuses it, builder and check.
#[test]
fn current_rule_credit_before_spend_exactly_covering_is_refused() {
    let (built, checked, fresh) = credit_case(530, U256::ZERO, worst_transfer(), false);
    assert!(!built.contains(&fresh), "the rs builder leaves the spend out");
    assert_eq!(checked, Err(format!("{fresh}: 1 transactions cost {} of a balance of 0", worst_transfer())));
}

/// The same, the credit one wei short of the worst case: refused (by every
/// reading of the rule).
#[test]
fn current_rule_credit_before_spend_one_wei_short_is_refused() {
    let short = worst_transfer() - U256::from(1);
    let (built, checked, fresh) = credit_case(532, U256::ZERO, short, false);
    assert!(!built.contains(&fresh));
    assert_eq!(checked, Err(format!("{fresh}: 1 transactions cost {} of a balance of 0", worst_transfer())));
}

/// Parent balance plus a credit before the spend exactly covering (half and
/// half): rs counts only the parent half and refuses.
#[test]
fn current_rule_parent_plus_credit_exactly_covering_is_refused() {
    let half = worst_transfer() / U256::from(2);
    let credit = worst_transfer() - half;
    let (built, checked, fresh) = credit_case(534, half, credit, false);
    assert!(!built.contains(&fresh));
    assert_eq!(checked, Err(format!("{fresh}: 1 transactions cost {} of a balance of {half}", worst_transfer())));
}

/// Spend first, then fund (parent 0): refused by rs, as by the corrected
/// rule (a credit after the sender's first transaction does not count).
#[test]
fn current_rule_spend_then_fund_is_refused() {
    let (built, checked, fresh) = credit_case(536, U256::ZERO, U256::from(10u128.pow(18)), true);
    assert!(!built.contains(&fresh));
    assert_eq!(checked, Err(format!("{fresh}: 1 transactions cost {} of a balance of 0", worst_transfer())));
}

/// Control: the parent balance alone exactly covering, no credit needed:
/// built and passed.
#[test]
fn current_rule_parent_balance_exactly_covering_is_included() {
    let (built, checked, fresh) = credit_case(538, worst_transfer(), U256::from(1), false);
    assert!(built.contains(&fresh), "the rs builder builds the spend");
    assert_eq!(checked, Ok(()));
}

/// The credit cases' block of both executes (the funding lands before the
/// spend and covers it): what rs refuses is includability, not execution.
#[test]
fn current_rule_credit_before_spend_executes() {
    let (funder, fresh) = (key(540), key(541));
    let to = Address::repeat_byte(0x55);
    let accounts = vec![rich(funder.address()), HarnessAccount { address: to, nonce: 0, balance: U256::from(1), code: None }];
    let fund = signed(&funder, CHAIN_ID, 0, FUND_GAS, FEE_CAP, 1_000_000_000, TxKind::Call(fresh.address()), worst_transfer(), Bytes::new());
    let txs = vec![fund, transfer(&fresh, 0, 21_000, to)];
    let built = build(&accounts, txs.clone());
    execute(&accounts, &foreign_block(&built, &txs)).expect("the executor runs both");
}
