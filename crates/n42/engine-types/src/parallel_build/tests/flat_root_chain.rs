//! `N42_FLAT_TABLE=on` against the table off, block by block on a long
//! chain: two nodes walk the same block tree from the same genesis, one
//! reading the batches' parent accounts through the flat table in
//! [`Mode::On`] (its stack read only on a fallback, its own outputs absorbed
//! into its table the ways the node files them), the other with no table.
//! Each block's skipped set, receipts, gas, bundle (reverts and contracts
//! included), post-state and QMDB root are compared, the root along each
//! node's own path (a sibling or a deep reorg reverts or rebuilds the tree
//! the same way on both).
//!
//! The walk mixes what the table's correctness rests on: forks (a sibling
//! at the tip's height, continuing on it, reorgs several blocks deep), cuts
//! (a writer pass dropped unfinished, a block never absorbed, a child of a
//! block the table did not write), builds filed under the builder's hash and
//! renamed (named before the child reads, or not), passes still writing
//! while the child's batches read (each part published late), sharded
//! filings with the residual laid over, fills at the tip, rebuilds on one
//! parent, and a table small enough that buckets fill and ways are evicted.
//! After every absorb the table is also swept: every answer it gives at the
//! new tip and at the tip's parent must be the node's state there.

use super::*;
use crate::flat_table::{self, Anchor, BlockId, FlatRead, FlatTable, Mode, Reason, Role};
use alloy_consensus::Typed2718 as _;
use n42_qmdb_state::{BlockChanges, QmdbState};
use std::collections::{BTreeMap, HashMap};

/// An account: its info (code kept on it) and its storage.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Acct {
    info: AccountInfo,
    storage: BTreeMap<U256, U256>,
}

type State = BTreeMap<Address, Acct>;

/// xorshift, so a seed replays a run.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }
    fn chance(&mut self, percent: u64) -> bool {
        self.below(100) < percent
    }
}

const SENDERS: u64 = 150;
const DELEGATED_SENDER: u64 = 31;
/// Fresh recipients are `addr(FRESH_BASE + k)`.
const FRESH_BASE: u64 = 0x4_0000;

fn genesis() -> State {
    let mut s = State::new();
    let plain = |balance: u64| Acct { info: AccountInfo { balance: U256::from(balance), ..Default::default() }, storage: BTreeMap::new() };
    for i in 1..=SENDERS {
        if i != DELEGATED_SENDER {
            s.insert(addr(i), plain(FUND));
        }
    }
    s.insert(addr(BENEFICIARY), plain(1));
    // PUSH1 0 CALLDATALOAD PUSH1 0 SSTORE STOP
    let code = Bytecode::new_raw(Bytes::from_static(&[0x60, 0x00, 0x35, 0x60, 0x00, 0x55, 0x00]));
    s.insert(addr(STORE), Acct { info: AccountInfo::default().with_code(code), storage: BTreeMap::new() });
    let mut delegation = vec![0xef, 0x01, 0x00];
    delegation.extend_from_slice(addr(2).as_slice());
    let code = Bytecode::new_raw(Bytes::from(delegation));
    s.insert(
        addr(DELEGATED_SENDER),
        Acct { info: AccountInfo { balance: U256::from(FUND), ..AccountInfo::default().with_code(code) }, storage: BTreeMap::new() },
    );
    s
}

fn db_of(state: &State) -> CacheDB<EmptyDB> {
    let mut db = CacheDB::new(EmptyDB::default());
    for (address, acct) in state {
        db.insert_account_info(address, acct.info.clone());
        for (k, v) in &acct.storage {
            db.insert_account_storage(address, k, v);
        }
    }
    db
}

/// `parent` with a block's bundle applied.
fn apply(parent: &State, bundle: &BundleState) -> State {
    let mut s = parent.clone();
    for (address, account) in &bundle.state {
        match &account.info {
            None => {
                s.remove(address);
            }
            Some(info) => {
                let mut info = info.clone();
                let old = s.get(address);
                if info.code.is_none() && info.code_hash != alloy_primitives::KECCAK256_EMPTY {
                    info.code = bundle
                        .contracts
                        .get(&info.code_hash)
                        .cloned()
                        .or_else(|| old.and_then(|o| o.info.code.clone()));
                }
                let mut storage = old.map(|o| o.storage.clone()).unwrap_or_default();
                for (slot, value) in &account.storage {
                    if value.present_value.is_zero() {
                        storage.remove(slot);
                    } else {
                        storage.insert(*slot, value.present_value);
                    }
                }
                s.insert(*address, Acct { info, storage });
            }
        }
    }
    s
}

fn genesis_changes(state: &State) -> BlockChanges {
    let mut b = BundleState::builder(0..=0);
    for (address, acct) in state {
        b = b.state_present_account_info(*address, acct.info.clone());
    }
    n42_qmdb_reth::changes_from_execution(&b.build(), false)
}

fn env_at(c: &Config, number: u64) -> reth_evm::EvmEnvFor<Config> {
    let header = timing_header(alloy_consensus::Header {
        number,
        timestamp: 1_000 + 8 * number,
        gas_limit: 30_000_000,
        base_fee_per_gas: Some(7),
        beneficiary: addr(BENEFICIARY),
        ..Default::default()
    });
    c.evm_env(&n42_header::N42Header::from(header)).expect("env")
}

/// A block's transactions and withdrawals, drawn from the parent's state
/// (the two nodes' states are compared equal before this is drawn).
fn draw_block(rng: &mut Rng, parent: &State, fresh: &mut u64) -> (Vec<Recovered<N42TxEnvelope>>, Vec<Withdrawal>) {
    let mut txs = Vec::new();
    let existing: Vec<Address> = parent.keys().copied().filter(|a| *a != addr(BENEFICIARY) && *a != addr(STORE)).collect();
    let new_fresh = |rng: &mut Rng, fresh: &mut u64| {
        *fresh += 1 + rng.below(2);
        addr(FRESH_BASE + *fresh)
    };
    let senders = 4 + rng.below(36);
    let mut used = std::collections::HashSet::new();
    for _ in 0..senders {
        // A sender: a funded original, or now and then a created account.
        let from = if rng.chance(8) && *fresh > 0 { FRESH_BASE + 1 + rng.below(*fresh) } else { 1 + rng.below(SENDERS) };
        if from == DELEGATED_SENDER || !used.insert(from) || !parent.contains_key(&addr(from)) {
            continue;
        }
        let mut nonce = parent[&addr(from)].info.nonce;
        for _ in 0..1 + rng.below(3) {
            let roll = rng.below(100);
            let value = 1 + rng.below(1_000_000);
            let existing_to = existing[rng.below(existing.len() as u64) as usize];
            let tx = match roll {
                0..=82 => transfer(from, nonce, existing_to, value),
                83..=91 => transfer(from, nonce, new_fresh(rng, fresh), value),
                // Zero value to an account that does not exist: evm2's.
                92..=93 => transfer(from, nonce, new_fresh(rng, fresh), 0),
                // A nonce ahead, value the sender lacks: skipped.
                94 => transfer(from, nonce + 1, existing_to, value),
                95 => transfer(from, nonce, existing_to, u64::MAX / 2),
                _ => legacy_tx(from, nonce, existing_to, value, Some(1)),
            };
            if roll != 94 && roll != 95 {
                nonce += 1;
            }
            txs.push(tx);
        }
    }
    // Now and then a contract call that writes storage, a transfer to or
    // from the delegated account (the batches' merge refuses an account
    // with code, and the block goes to the serial path on both nodes).
    if rng.chance(4) {
        let from = 1 + rng.below(SENDERS);
        if !used.contains(&from) && from != DELEGATED_SENDER && parent.contains_key(&addr(from)) {
            txs.push(transfer(from, parent[&addr(from)].info.nonce, addr(DELEGATED_SENDER), 1 + rng.below(1_000)));
        }
    }
    if rng.chance(3) {
        let nonce = parent[&addr(DELEGATED_SENDER)].info.nonce;
        txs.push(transfer(DELEGATED_SENDER, nonce, addr(1 + rng.below(SENDERS)), 1 + rng.below(1_000)));
    }
    if rng.chance(5) {
        let from = 1 + rng.below(SENDERS);
        if !used.contains(&from) && parent.contains_key(&addr(from)) {
            let nonce = parent[&addr(from)].info.nonce;
            txs.push(tx(from, nonce, addr(STORE), 1, 100_000, Bytes::from(B256::from(U256::from(rng.next())).to_vec())));
        }
    }
    let mut withdrawals = Vec::new();
    for index in 0..rng.below(4) {
        let address = if rng.chance(30) { new_fresh(rng, fresh) } else { existing[rng.below(existing.len() as u64) as usize] };
        withdrawals.push(Withdrawal { index, validator_index: 0, address, amount: 1 + rng.below(1_000) });
    }
    (txs, withdrawals)
}

/// One node's execution of a block: the build's batches (with the flat
/// table's reads when `flat` is given) committed through the block executor,
/// or, when the batches refuse the block, the stock executor transaction by
/// transaction, dropping what it refuses (the builder's serial path).
struct Ran {
    out: Output,
    skipped: Vec<usize>,
    refused: Option<String>,
}

fn execute(c: &Config, number: u64, parent: &State, txs: &[Recovered<N42TxEnvelope>], w: &[Withdrawal], flat: Option<FlatRead>) -> Ran {
    let env = env_at(c, number);
    let convert = |i: usize| txs[i].clone().map(evm2::ethereum::TxEnvelope::from);
    let keys = keys(txs);
    let direct = DirectTransfers::of_env(&env, crate::direct_transfer::shape_of).expect("Osaka has the path").with_flat(flat);
    let open = || Some(db_of(parent));
    let run = execute_batches(c, &env, &keys, None, &convert, &open, None, addr(BENEFICIARY), Dispatch::LargestFirst(4), Some(&direct));
    let mut ex = c.block_executor_factory().create_executor(c.evm_with_env(db_of(parent), env.clone()), timing_ctx(w));
    ex.apply_pre_execution_changes().expect("pre");
    match run {
        Ok(run) => {
            let skipped = run.skipped.clone();
            let results = run.executed.into_iter().map(|e| {
                let tx_type = n42_tx_types::N42TxType::try_from(txs[e.index].ty()).expect("a type");
                (e.result, tx_type)
            });
            commit_run(&mut ex, results, run.merged, CacheScope::All).expect("the commit");
            Ran { out: ex.finish().expect("the finish"), skipped, refused: None }
        }
        Err(refused) => {
            let mut skipped = Vec::new();
            for (i, t) in txs.iter().enumerate() {
                if ex.execute_transaction(t.clone()).is_err() {
                    skipped.push(i);
                }
            }
            Ran { out: ex.finish().expect("the finish"), skipped, refused: Some(refused.to_string()) }
        }
    }
}

/// The first difference between two nodes' executions of one block.
fn differ(on: &Ran, off: &Ran) -> Option<String> {
    if on.refused != off.refused {
        return Some(format!("refusal {:?} against {:?}", on.refused, off.refused));
    }
    if on.skipped != off.skipped {
        return Some(format!("skipped {:?} against {:?}", on.skipped, off.skipped));
    }
    if on.out.result.receipts != off.out.result.receipts {
        return Some("receipts".into());
    }
    if on.out.result.gas_used != off.out.result.gas_used {
        return Some(format!("gas {} against {}", on.out.result.gas_used, off.out.result.gas_used));
    }
    if on.out.state.state != off.out.state.state {
        let mut d: Vec<_> = on.out.state.state.iter().filter(|(a, x)| off.out.state.state.get(*a) != Some(*x)).map(|(a, _)| *a).collect();
        d.extend(off.out.state.state.keys().filter(|a| !on.out.state.state.contains_key(*a)));
        return Some(format!("bundle state differs at {d:?}"));
    }
    if sorted_reverts(&on.out.state) != sorted_reverts(&off.out.state) {
        return Some("reverts".into());
    }
    if on.out.state.contracts != off.out.state.contracts {
        return Some("contracts".into());
    }
    None
}

/// A node's QMDB tree along its own path: applied on the tip, reverted to a
/// parent still on the path, rebuilt from genesis otherwise.
struct Roots {
    tree: QmdbState,
    path: Vec<B256>,
    rebuilds: u64,
    reverts: u64,
}

impl Roots {
    fn new(genesis_hash: B256, genesis: &BlockChanges) -> Self {
        let mut tree = QmdbState::new();
        tree.apply_block(0, genesis).expect("genesis");
        Self { tree, path: vec![genesis_hash], rebuilds: 0, reverts: 0 }
    }

    fn apply(&mut self, number: u64, hash: B256, parent: B256, changes: &HashMap<B256, (u64, B256, BlockChanges)>) -> B256 {
        let parent_number = number - 1;
        let on_path = self.path.get(parent_number as usize) == Some(&parent);
        if on_path && self.path.len() as u64 != number {
            let back = self.path.len() as u64 - number;
            if back < 60 && parent_number > 0 {
                self.tree.revert_to(parent_number).expect("a checkpoint");
                self.path.truncate(number as usize);
                self.reverts += 1;
            } else {
                self.rebuild(parent, changes);
            }
        } else if !on_path {
            self.rebuild(parent, changes);
        }
        let root = self.tree.apply_block(number, &changes[&hash].2).expect("the root");
        self.path.push(hash);
        root
    }

    fn rebuild(&mut self, parent: B256, changes: &HashMap<B256, (u64, B256, BlockChanges)>) {
        let mut chain = vec![parent];
        while changes[chain.last().expect("a block")].0 > 0 {
            chain.push(changes[chain.last().expect("a block")].1);
        }
        chain.reverse();
        let mut tree = QmdbState::new();
        for (number, hash) in chain.iter().enumerate() {
            tree.apply_block(number as u64, &changes[hash].2).expect("replay");
        }
        self.tree = tree;
        self.path = chain;
        self.rebuilds += 1;
    }
}

/// How the on node files a block into its table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Filing {
    /// `absorb_output`, waited for.
    Whole,
    /// `absorb_sharded`: the bundle split over four shards, the beneficiary,
    /// the withdrawal recipients and the destroyed accounts the residual.
    Sharded,
    /// `begin_with` now, the parts written on another thread while the next
    /// block's batches read (each part published late).
    Running,
    /// A pass begun and dropped part-way: a cut.
    Dropped,
    /// Never filed (the node did not absorb it): its child cuts.
    Skipped,
    /// Filed with one changed account left out: the negative control.
    Corrupt,
}

/// What the reader beside a running pass saw.
#[derive(Debug, Default)]
struct During {
    answers: u64,
    probed: u64,
    unwritten: u64,
    wrong: Option<String>,
}

#[derive(Debug, Default)]
struct Report {
    during_answers: u64,
    during_probed: u64,
    during_unwritten: u64,
    blocks: u64,
    siblings: u64,
    reorgs: u64,
    renamed: u64,
    renamed_unnamed: u64,
    rebuilt: u64,
    filings: BTreeMap<&'static str, u64>,
    txs: u64,
    skipped: u64,
    refused_blocks: u64,
    refusals: BTreeMap<String, u64>,
    sweep_answers: u64,
    sweep_fallbacks: [u64; flat_table::REASONS],
    root_reverts: u64,
    root_rebuilds: u64,
    /// The first block where the nodes differ: (number, what).
    divergence: Option<(u64, String)>,
    /// The first wrong answer the sweep found.
    wrong_answer: Option<String>,
}

/// The table answers the sweep gives at `anchor`, checked against `truth`.
fn sweep(table: &FlatTable, anchor: (u64, B256), truth: &State, universe: &[Address], report: &mut Report) {
    let Some(reader) = table.open(anchor.0, anchor.1) else { return };
    for address in universe {
        match table.lookup_hit(&reader, address) {
            Ok(hit) => {
                report.sweep_answers += 1;
                let want = truth.get(address).map(|a| &a.info);
                if !flat_table::same(want, hit.answer) && report.wrong_answer.is_none() {
                    report.wrong_answer = Some(format!("{address} at {anchor:?}: table {:?}, state {want:?}", hit.answer));
                }
            }
            Err((reason, _)) => {
                let i = [
                    Reason::OlderThanPrev,
                    Reason::OffLineage,
                    Reason::Stale,
                    Reason::NotRepresentable,
                    Reason::BucketFull,
                    Reason::Empty,
                    Reason::Busy,
                    Reason::Unwritten,
                ]
                .iter()
                .position(|r| *r == reason)
                .expect("a reason");
                report.sweep_fallbacks[i] += 1;
            }
        }
    }
}

fn file_name(f: Filing) -> &'static str {
    match f {
        Filing::Whole => "whole",
        Filing::Sharded => "sharded",
        Filing::Running => "running",
        Filing::Dropped => "dropped",
        Filing::Skipped => "skipped",
        Filing::Corrupt => "corrupt",
    }
}

/// The sharded filing of `out`: four shards (no beneficiary, nothing
/// destroyed), the rest the residual.
fn absorb_split(table: &FlatTable, block: BlockId, out: &Output, w: &[Withdrawal]) {
    use crate::output_shards::OutputShards;
    let shards = OutputShards::with_index_live(addr(BENEFICIARY), 8, 4, false, false);
    let kept: Vec<Address> = w.iter().map(|w| w.address).collect();
    let mut parts: Vec<BundleState> = (0..4).map(|_| BundleState::default()).collect();
    let mut residual = BundleState::default();
    for (k, (address, account)) in out.state.state.iter().enumerate() {
        if *address == addr(BENEFICIARY) || account.info.is_none() || kept.contains(address) {
            residual.state.insert(*address, account.clone());
        } else {
            parts[k % 4].state.insert(*address, account.clone());
        }
    }
    for part in parts {
        shards.add(part);
    }
    let frozen = shards.freeze();
    flat_table::absorb_sharded(table, block, &frozen, &residual);
}

#[allow(clippy::too_many_lines)]
fn run_chain(seed: u64, steps: u64, slots: usize, corrupt_every: Option<u64>, quiet: bool) -> Report {
    let c = prague(true);
    let table: &'static FlatTable = Box::leak(Box::new(FlatTable::new(slots)));
    let mut rng = Rng(seed);
    let mut report = Report::default();
    let genesis_hash = B256::with_last_byte(0xaa);
    let g = Arc::new(genesis());
    // hash -> (number, parent, the on node's state, the off node's state)
    let mut blocks: HashMap<B256, (u64, B256, Arc<State>, Arc<State>)> = HashMap::new();
    blocks.insert(genesis_hash, (0, B256::ZERO, Arc::clone(&g), Arc::clone(&g)));
    let mut changes_on: HashMap<B256, (u64, B256, BlockChanges)> = HashMap::new();
    let mut changes_off: HashMap<B256, (u64, B256, BlockChanges)> = HashMap::new();
    let gc = genesis_changes(&g);
    changes_on.insert(genesis_hash, (0, B256::ZERO, gc.clone()));
    changes_off.insert(genesis_hash, (0, B256::ZERO, gc.clone()));
    let mut roots_on = Roots::new(genesis_hash, &gc);
    let mut roots_off = Roots::new(genesis_hash, &gc);
    // The branch the walk follows, newest last.
    let mut branch: Vec<B256> = vec![genesis_hash];
    let mut fresh = 0u64;
    let mut serial = 1u64;
    // A filing still to run beside the next block (`Filing::Running`).
    let mut running: Option<(BlockId, Arc<Output>, B256)> = None;
    // Builds filed under the builder's hash: sealed -> built.
    let mut built_of: HashMap<B256, B256> = HashMap::new();
    let mut universe: Vec<Address> = g.keys().copied().collect();
    for step in 0..steps {
        // The parent: the branch's tip mostly; a sibling of the tip; a block
        // several back (a reorg); far back now and then.
        let tip = *branch.last().expect("a block");
        let roll = rng.below(100);
        let (fork, deep) = if quiet { (2, 3) } else { (8, 12) };
        let (parent, sibling) = if roll < fork && branch.len() > 1 {
            report.siblings += 1;
            (branch[branch.len() - 2], true)
        } else if roll < deep && branch.len() > 4 {
            report.reorgs += 1;
            let back = 2 + rng.below((branch.len() as u64 - 2).min(30));
            (branch[branch.len() - 1 - back as usize], true)
        } else {
            (tip, false)
        };
        let (pnum, _, ref pstate_on, ref pstate_off) = blocks[&parent].clone();
        if pstate_on != pstate_off && report.divergence.is_none() {
            report.divergence = Some((pnum, "states".into()));
        }
        if report.divergence.is_some() {
            break;
        }
        let number = pnum + 1;
        let (txs, w) = draw_block(&mut rng, pstate_off, &mut fresh);
        report.txs += txs.len() as u64;
        let hash = B256::left_padding_from(&(0x1_0000_0000 + serial).to_be_bytes());
        serial += 1;
        // The on node's read anchor: the parent as the child knows it (its
        // sealed hash), named to its built hash where the build named it.
        let role = if rng.chance(50) { Role::Build } else { Role::Import };
        let flat = FlatRead { table, anchor: Anchor { number: pnum, hash: parent, role }, mode: Mode::On, every: 1 };
        // A filing left running: begun now, written beside the batches.
        let finished = &std::sync::atomic::AtomicBool::new(false);
        let during = std::sync::Mutex::new(During::default());
        let (on, off) = std::thread::scope(|scope| {
            if let Some((block, out, sealed)) = running.take() {
                let truth = Arc::clone(&blocks[&sealed].2);
                let out2 = Arc::clone(&out);
                let touched: flat_table::Touched = Arc::new(move |a: &Address| out2.state.state.contains_key(a));
                if let Some(pass) = table.begin_with(block, Some(touched)) {
                    let delay = rng.below(3);
                    scope.spawn(move || {
                        let entries: Vec<(Address, Option<AccountInfo>)> = out.state.state.iter().map(|(a, x)| (*a, x.info.clone())).collect();
                        let parts = |part: usize, f: &mut dyn FnMut(&Address, Option<&AccountInfo>)| {
                            std::thread::sleep(std::time::Duration::from_millis(delay));
                            for (a, i) in entries.iter().skip(part * 8).take(8) {
                                f(a, i.as_ref());
                            }
                        };
                        pass.write_parts(entries.len().div_ceil(8), &parts);
                        pass.finish();
                        finished.store(true, std::sync::atomic::Ordering::SeqCst);
                    });
                    // A reader at the block being written, beside the pass:
                    // each answer it gets is the block's state.
                    let (universe, during) = (universe.clone(), &during);
                    scope.spawn(move || {
                        let mut d = During::default();
                        loop {
                            let last = finished.load(std::sync::atomic::Ordering::SeqCst);
                            let Some(reader) = table.open(block.number, block.hash) else { break };
                            for address in &universe {
                                match table.lookup_hit(&reader, address) {
                                    Ok(hit) => {
                                        d.answers += 1;
                                        d.probed += u64::from(hit.probed);
                                        let want = truth.get(address).map(|a| &a.info);
                                        if !flat_table::same(want, hit.answer) && d.wrong.is_none() {
                                            d.wrong = Some(format!("{address} at {} during its pass: table {:?}, state {want:?}", block.number, hit.answer));
                                        }
                                    }
                                    Err((Reason::Unwritten, _)) => d.unwritten += 1,
                                    Err(_) => {}
                                }
                            }
                            if last {
                                break;
                            }
                        }
                        *during.lock().expect("the counts") = d;
                    });
                }
            }
            let on = execute(&c, number, pstate_on, &txs, &w, Some(flat));
            let off = execute(&c, number, pstate_off, &txs, &w, None);
            (on, off)
        });
        let d = during.into_inner().expect("the counts");
        report.during_answers += d.answers;
        report.during_probed += d.probed;
        report.during_unwritten += d.unwritten;
        if report.wrong_answer.is_none() {
            report.wrong_answer = d.wrong;
        }
        // A rebuild on the same parent (the leader's second build): the
        // same answer, the table read again after the first's fills.
        if rng.chance(12) {
            report.rebuilt += 1;
            let again = execute(&c, number, pstate_on, &txs, &w, Some(flat));
            if let Some(d) = differ(&again, &on) {
                report.divergence = Some((number, format!("rebuild: {d}")));
                break;
            }
        }
        report.blocks += 1;
        report.skipped += off.skipped.len() as u64;
        report.refused_blocks += u64::from(off.refused.is_some());
        if let Some(r) = &off.refused {
            *report.refusals.entry(r.chars().take(60).collect()).or_default() += 1;
        }
        if let Some(d) = differ(&on, &off) {
            report.divergence = Some((number, d));
            break;
        }
        let state_on = Arc::new(apply(pstate_on, &on.out.state));
        let state_off = Arc::new(apply(pstate_off, &off.out.state));
        for a in on.out.state.state.keys() {
            if !universe.contains(a) {
                universe.push(*a);
            }
        }
        changes_on.insert(hash, (number, parent, n42_qmdb_reth::changes_from_execution(&on.out.state, false)));
        changes_off.insert(hash, (number, parent, n42_qmdb_reth::changes_from_execution(&off.out.state, false)));
        let root_on = roots_on.apply(number, hash, parent, &changes_on);
        let root_off = roots_off.apply(number, hash, parent, &changes_off);
        if root_on != root_off {
            report.divergence = Some((number, format!("root {root_on} against {root_off}")));
            break;
        }
        if state_on != state_off {
            report.divergence = Some((number, "post-state".into()));
            break;
        }
        blocks.insert(hash, (number, parent, Arc::clone(&state_on), state_off));
        if sibling {
            // The new block hangs off an older one: follow it, or keep the
            // old branch (its tip stays the next parent).
            if rng.chance(50) {
                let at = branch.iter().position(|b| *b == parent).expect("on the branch");
                branch.truncate(at + 1);
                branch.push(hash);
            }
        } else {
            branch.push(hash);
        }
        // The on node files the block: under its builder's hash now and
        // then, renamed to the sealed one (named before the child reads, or
        // not).
        let filed_hash = if rng.chance(10) {
            let built = B256::left_padding_from(&(0x2_0000_0000 + serial).to_be_bytes());
            built_of.insert(hash, built);
            if rng.chance(80) {
                table.name(built, hash);
                report.renamed += 1;
            } else {
                report.renamed_unnamed += 1;
            }
            built
        } else {
            hash
        };
        let parent_filed = parent;
        let block = BlockId { number, hash: filed_hash, parent: parent_filed };
        let filing = match corrupt_every {
            Some(every) if step % every == every - 1 => Filing::Corrupt,
            _ => match (rng.below(100), quiet) {
                (0..=44, _) => Filing::Whole,
                (45..=64, _) => Filing::Sharded,
                (65..=87, _) | (88..=98, true) => Filing::Running,
                (88..=93, false) | (99, true) => Filing::Dropped,
                _ => Filing::Skipped,
            },
        };
        *report.filings.entry(file_name(filing)).or_default() += 1;
        let out = Arc::new(on.out);
        match filing {
            Filing::Whole => flat_table::absorb_output(table, block, &*out, "test"),
            Filing::Sharded => absorb_split(table, block, &out, &w),
            Filing::Running => running = Some((block, Arc::clone(&out), hash)),
            Filing::Dropped => {
                if let Some(pass) = table.begin(block) {
                    for (a, x) in out.state.state.iter().take(out.state.state.len() / 2) {
                        pass.put(a, x.info.as_ref());
                    }
                    drop(pass);
                }
            }
            Filing::Skipped => {}
            Filing::Corrupt => {
                if let Some(pass) = table.begin(block) {
                    // A changed sender left out: the table keeps its older
                    // version, which a reader at this block takes as current.
                    let left_out = out
                        .state
                        .state
                        .iter()
                        .find(|(a, x)| **a != addr(BENEFICIARY) && x.info.as_ref().is_some_and(|i| i.nonce > 0 && i.code_hash == alloy_primitives::KECCAK256_EMPTY))
                        .map(|(a, _)| *a);
                    for (a, x) in &out.state.state {
                        if Some(*a) != left_out {
                            pass.put(a, x.info.as_ref());
                        }
                    }
                    pass.finish();
                }
            }
        }
        if !matches!(filing, Filing::Running) {
            sweep(table, (number, filed_hash), &state_on, &universe, &mut report);
            sweep(table, (number, hash), &state_on, &universe, &mut report);
            let (pn, _, ps, _) = &blocks[&parent];
            sweep(table, (*pn, built_of.get(&parent).copied().unwrap_or(parent)), ps, &universe, &mut report);
        }
    }
    report.root_reverts = roots_on.reverts;
    report.root_rebuilds = roots_on.rebuilds;
    let t = table.totals();
    let n = |x: &std::sync::atomic::AtomicU64| x.load(std::sync::atomic::Ordering::Relaxed);
    eprintln!(
        "seed {seed:#x} slots {slots} quiet {quiet}: {} blocks, {} txs ({} skipped, {} blocks refused to the serial path), {} siblings, {} reorgs, \
         {} renamed (+{} never named), {} rebuilds, filings {:?}, root reverts {} rebuilds {}; table reads {} hits {} fills {} \
         mismatches {} cuts {} ways written {}; sweep answers {} fallbacks [older,off,stale,opaque,full,empty,busy,unwritten] {:?}; \
         during a running pass: {} answers ({} by the probe), {} unwritten; divergence {:?}; wrong answer {:?}; refusals {:?}",
        report.blocks,
        report.txs,
        report.skipped,
        report.refused_blocks,
        report.siblings,
        report.reorgs,
        report.renamed,
        report.renamed_unnamed,
        report.rebuilt,
        report.filings,
        report.root_reverts,
        report.root_rebuilds,
        n(&t.reads),
        n(&t.hits),
        n(&t.fills),
        n(&t.mismatches),
        n(&t.cuts),
        n(&t.written),
        report.sweep_answers,
        report.sweep_fallbacks,
        report.during_answers,
        report.during_probed,
        report.during_unwritten,
        report.divergence,
        report.wrong_answer,
        report.refusals,
    );
    report
}

/// Seeds and steps: `N42_FT_ROOT_SEEDS` (comma separated, hex) and
/// `N42_FT_ROOT_STEPS` widen the run.
fn seeds() -> Vec<u64> {
    std::env::var("N42_FT_ROOT_SEEDS")
        .ok()
        .map(|s| s.split(',').filter_map(|x| u64::from_str_radix(x.trim().trim_start_matches("0x"), 16).ok()).collect())
        .unwrap_or_else(|| vec![0x9e37_79b9_7f4a_7c15, 0xdead_beef_1234_5678])
}

fn steps() -> u64 {
    std::env::var("N42_FT_ROOT_STEPS").ok().and_then(|s| s.parse().ok()).unwrap_or(200)
}

/// The on node's root equals the off node's at every block of every walk,
/// with a large table and with a small one (buckets full, ways evicted), on
/// a walk that forks and cuts often and on a quiet one (long stretches on
/// one lineage, so older versions are read), and every answer the table
/// gives is the state's.
#[test]
fn flat_table_on_and_off_give_the_same_root_on_a_long_chain_with_forks_and_cuts() {
    for seed in seeds() {
        for (slots, quiet) in [(1 << 14, false), (256, false), (1 << 14, true)] {
            let r = run_chain(seed, steps(), slots, None, quiet);
            assert_eq!(r.divergence, None, "seed {seed:#x}, {slots} slots, quiet {quiet}");
            assert_eq!(r.wrong_answer, None, "seed {seed:#x}, {slots} slots, quiet {quiet}");
            assert!(r.blocks >= steps() * 9 / 10, "seed {seed:#x}: {} blocks", r.blocks);
            assert!(r.siblings > 0 && (quiet || r.reorgs > 0) && r.renamed > 0, "seed {seed:#x}: the walk forked and renamed");
            assert!(r.sweep_answers > 0 && r.during_probed > 0, "seed {seed:#x}: the table answered, beside a pass too");
        }
    }
}

/// The negative control: a filing that leaves one changed sender out (a
/// writer that loses an account) is caught -- by the sweep at once, and by
/// a root or result difference as soon as a child reads the account.
#[test]
fn a_filing_that_loses_an_account_is_caught() {
    let r = run_chain(0x5eed_5eed_5eed_5eed, 200, 1 << 14, Some(5), true);
    assert!(r.wrong_answer.is_some(), "the sweep sees the stale version");
    assert!(r.divergence.is_some(), "the nodes part: {r:?}");
}
