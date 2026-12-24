// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! gov5's block body on the wire, decoded without touching the transactions.
//!
//! `[header, transactions, verifiers, rewards, bal?]` is what travels on
//! gov5's block topic and on this node's direct body channel; the transport
//! that carries it lives in `n42-h2-net`. The decode lives here because two
//! processes need it: the validator, which identifies the body by the header
//! it hashes to, and the execution layer, which turns the same bytes into the
//! block it imports (`request::FOREIGN_BODY`) — and the execution layer must
//! not link libp2p to read a block.
//!
//! Nothing here is trusted beyond its own consistency: the header hashes to
//! the block hash the proposal named, the rewards hash to the header's
//! withdrawals root, and the transactions are left as the bytes they arrived
//! as — their root against the header is the execution layer's check, on the
//! side that has to decode them anyway.

use n42_header::N42Header as Header;
use alloy_eips::eip4895::Withdrawal;
use alloy_primitives::{keccak256, Address, Bytes, B256, U256};
use alloy_rlp::{Decodable, Encodable, Header as RlpHeader, RlpDecodable, RlpEncodable};
use alloy_rpc_types_engine::ExecutionData;

use crate::header_profile::{
    execution_data_from_raw_parts, gov5_rewards_root, rewards_to_withdrawals,
    validate_gov5_h2_header, N42HeaderProfile, MAX_HEADER_EXTRA_LEN,
};

/// Why a block body could not be read.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum BlockBodyError {
    /// The bytes are not the `[header, txs, verifiers, rewards]` list.
    #[error("invalid gov5 block RLP")]
    InvalidRlp,
    /// The header is not a shape the profile accepts.
    #[error("block header violates the {0:?} profile: {1}")]
    HeaderProfile(N42HeaderProfile, String),
    /// A reward cannot be a withdrawal, or the list does not decode.
    #[error("block rewards: {0}")]
    InvalidRewards(String),
    /// The rewards do not hash to the header's withdrawals root.
    #[error("block rewards root mismatch")]
    RewardsRootMismatch,
    /// The header does not hash to the block hash it was announced under.
    #[error("block body is not block {0}")]
    NotTheAnnouncedBlock(B256),
    /// More transactions than a gas limit of this size can pay for.
    #[error("more transactions than a gas limit of {gas_limit} can hold")]
    TooManyTransactions {
        /// The header's gas limit.
        gas_limit: u64,
    },
    /// The body is longer than the chain's `maxBlockBytes`.
    #[error("block body of {len} bytes, the chain's bound is {max}")]
    TooLong {
        /// The body's decoded length.
        len: u64,
        /// The bound.
        max: u64,
    },
    /// More rewards than [`MAX_BODY_REWARDS`].
    #[error("more than {0} block rewards")]
    TooManyRewards(usize),
    /// The transactions do not hash to the header's transactions root.
    #[error("block transactions root mismatch")]
    TransactionsRootMismatch,
    /// Profile 1 (`docs/P1_INCLUDABILITY_DRAFT.md` stage H, `body_verifiers`):
    /// the verifiers list must be empty.
    #[error("body_verifiers: a profile-1 block carries {0} verifier entries; the list must be empty")]
    Profile1Verifiers(usize),
    /// Profile 1 (`body_zkproof`): the block wire list has exactly four
    /// items; a fifth one, an explicit empty string included, is refused.
    #[error("body_zkproof: a profile-1 block carries a fifth wire item; slot 5 must be absent")]
    Profile1SlotFive,
    /// A compact body on profile 1: the compact and by-description roads
    /// carry no gov5 wire block, so neither stage H's body shape nor B15 can
    /// be checked on them; they do not exist on a profile-1 chain.
    #[error("body_zkproof: a compact body on a profile-1 chain; profile 1 takes the four-item gov5 block only")]
    Profile1Compact,
}

/// The most rewards read from a body under [`BodyLimits`]. A block pays its
/// proposer and the faucet; this leaves room for a committee of 512 twice.
pub const MAX_BODY_REWARDS: usize = 1024;

/// The most verifier entries counted for [`BlockBodyError::Profile1Verifiers`].
const MAX_COUNTED_VERIFIERS: usize = 16;

/// The bounds a body is read within, from the chain's configuration and never
/// from the header that came with the body. They bound what reading costs;
/// they are not validity rules.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BodyLimits {
    /// The chain's constant gas limit (A23).
    pub gas_limit: u64,
    /// The chain's `maxBlockBytes` (B15), on the decoded length.
    pub max_bytes: u64,
}

impl BodyLimits {
    /// The most transactions a body may list: what the gas limit holds of the
    /// cheapest one.
    pub const fn max_transactions(&self) -> u64 {
        self.gas_limit / MIN_TX_GAS
    }
}

/// Whether this process runs profile 1's body rules (stage H's
/// `body_verifiers` and `body_zkproof`): set once at start by the validator
/// and the execution layer on a profile-1 chain
/// ([`set_profile1_body_rules`]); off, a fifth item is the EIP-7928 access
/// list and the verifiers are skipped, as before.
static PROFILE1_BODY_RULES: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Turns profile 1's body rules on for every decode in this process
/// ([`decode_raw_block_body_ref`] and the callers built on it).
pub fn set_profile1_body_rules(on: bool) {
    PROFILE1_BODY_RULES.store(on, std::sync::atomic::Ordering::Relaxed);
}

/// Whether [`set_profile1_body_rules`] turned profile 1's body rules on.
pub fn profile1_body_rules() -> bool {
    PROFILE1_BODY_RULES.load(std::sync::atomic::Ordering::Relaxed)
}

/// Profile 1's body shape (stage H, `body_verifiers` and `body_zkproof`):
/// the verifiers list (third item) is empty (entries are counted up to a
/// fixed bound for the error) and there is no fifth item --
/// by presence, not by length, so an explicit `0x80` is refused too. Reads
/// only the list structure; whatever else is wrong with the bytes is the
/// decoder's to say. The same function at intake and in every decode, so
/// the vote and the import refuse the same bodies.
pub fn check_profile1_body_shape(encoded: &[u8]) -> Result<(), BlockBodyError> {
    let mut payload = encoded;
    let outer = RlpHeader::decode(&mut payload).map_err(|_| BlockBodyError::InvalidRlp)?;
    if !outer.list || outer.payload_length != payload.len() {
        return Err(BlockBodyError::InvalidRlp);
    }
    take_rlp_item(&mut payload).ok_or(BlockBodyError::InvalidRlp)?;
    take_rlp_item(&mut payload).ok_or(BlockBodyError::InvalidRlp)?;
    let mut verifiers = take_rlp_list_item(&mut payload).ok_or(BlockBodyError::InvalidRlp)?;
    // The list's own header off; what is left is its entries.
    RlpHeader::decode(&mut verifiers).map_err(|_| BlockBodyError::InvalidRlp)?;
    if !verifiers.is_empty() {
        let mut cursor = verifiers;
        let mut count = 0usize;
        while !cursor.is_empty() {
            if take_rlp_item(&mut cursor).is_none() {
                // A malformed entry is still an entry.
                count += 1;
                break;
            }
            count += 1;
            if count >= MAX_COUNTED_VERIFIERS {
                break;
            }
        }
        return Err(BlockBodyError::Profile1Verifiers(count));
    }
    take_rlp_item(&mut payload).ok_or(BlockBodyError::InvalidRlp)?;
    if !payload.is_empty() {
        return Err(BlockBodyError::Profile1SlotFive);
    }
    Ok(())
}

/// The least gas any transaction costs under any rules this decoder serves:
/// a plain transfer is 21,000 before EIP-2780 and 12,000 after it (Amsterdam,
/// chain P1). The decoder sees only the header, not the fork schedule, so the
/// bound is the cheapest case; a block over it is refused whatever the fork.
const MIN_TX_GAS: u64 = 12_000;

/// One reward on the wire: gov5's `Reward{Address, Amount}` under reflective
/// RLP, `[address, amount]`.
#[derive(Debug, RlpEncodable, RlpDecodable)]
pub struct RewardRlp {
    /// Who is credited.
    pub address: Address,
    /// How much, in wei.
    pub amount: U256,
}

/// The same wire form, from transactions that are already EIP-2718 bytes.
///
/// What a node that *built* the block has: the payload it got back from the
/// execution layer carries every transaction as the bytes this encoding wants,
/// and the header came out of sealing. Going through [`TxEnvelope`] to get here
/// decodes each of them and encodes it straight back — 346-401 ms for a
/// 163,000-transaction block, against 9-10 ms to compress the nineteen
/// megabytes that come out.
pub fn encode_block_rlp_raw(
    header: &Header,
    transaction_bytes: &[Bytes],
    rewards: &[(Address, U256)],
    bal: Option<&Bytes>,
) -> Vec<u8> {
    let mut header_rlp = Vec::new();
    header.encode(&mut header_rlp);
    let verifiers = Vec::<Bytes>::new();
    let rewards = rewards
        .iter()
        .map(|(address, amount)| RewardRlp { address: *address, amount: *amount })
        .collect::<Vec<_>>();
    // The transaction list encoded by hand, because a slice of `Bytes` is not
    // `Encodable` and collecting it into a `Vec` to borrow the impl would
    // allocate a second copy of every transaction in the block. This is what
    // `Vec<Bytes>` encodes to: an RLP list of RLP strings.
    let items_length: usize = transaction_bytes.iter().map(Encodable::length).sum();
    let transactions_length =
        RlpHeader { list: true, payload_length: items_length }.length_with_payload();
    let bal_length = bal.map_or(0, alloy_rlp::Encodable::length);
    let payload_length = header_rlp.len()
        + transactions_length
        + verifiers.length()
        + rewards.length()
        + bal_length;
    let mut encoded = Vec::with_capacity(payload_length + 16);
    RlpHeader {
        list: true,
        payload_length,
    }
    .encode(&mut encoded);
    encoded.extend_from_slice(&header_rlp);
    RlpHeader { list: true, payload_length: items_length }.encode(&mut encoded);
    for raw in transaction_bytes {
        raw.encode(&mut encoded);
    }
    verifiers.encode(&mut encoded);
    rewards.encode(&mut encoded);
    // Fifth, and only when there is one: the decoder has always tolerated a
    // trailing item, so a producer that sends none stays byte-identical to what
    // it sent before.
    if let Some(bal) = bal {
        bal.encode(&mut encoded);
    }
    encoded
}

/// The length of [`encode_block_rlp_raw`]'s output with no fifth item --
/// the canonical gov5 wire form of a block, `[header, txs, [], rewards]`,
/// which is unique once slot 5 is absent and the verifiers empty (profile
/// 1's body rules) -- computed without encoding it. B15 (`block_size`) is
/// measured on this form; a path that never saw the wire bytes (the Engine
/// API's newPayload) measures the block this way.
pub fn gov5_wire_len(header: &Header, transaction_bytes: &[Bytes], rewards: &[(Address, U256)]) -> usize {
    let items_length: usize = transaction_bytes.iter().map(Encodable::length).sum();
    let transactions_length = RlpHeader { list: true, payload_length: items_length }.length_with_payload();
    let rewards = rewards
        .iter()
        .map(|(address, amount)| RewardRlp { address: *address, amount: *amount })
        .collect::<Vec<_>>();
    let payload_length = header.length() + transactions_length + Vec::<Bytes>::new().length() + rewards.length();
    RlpHeader { list: true, payload_length }.length_with_payload()
}

/// A block body with its transactions left as the bytes they arrived as.
///
/// What a follower needs: the header to remember and vote on, the bytes to
/// hand to its execution layer. Decoding 163,000 transactions into envelopes
/// and encoding them back was ~200 ms on the follower's critical path, and
/// the transactions-root check that decoding enabled is one the execution
/// layer repeats before it accepts the block.
#[derive(Debug, Clone)]
pub struct RawBlockBody {
    /// Keccak of the header RLP, which is the hash the proposal named.
    pub block_hash: B256,
    /// The header, exactly as the producer sealed it.
    pub header: Header,
    /// Each transaction's EIP-2718 bytes, in block order.
    pub transactions: Vec<Bytes>,
    /// gov5's rewards, as sent.
    pub rewards: Vec<(Address, U256)>,
    /// The rewards as the withdrawals this node's execution layer credits.
    pub withdrawals: Vec<Withdrawal>,
    /// The EIP-7928 block access list, when the producer sent one.
    pub bal: Option<Bytes>,
}

impl RawBlockBody {
    /// The Engine API form of this block, straight from the bytes.
    pub fn execution_data(&self) -> ExecutionData {
        execution_data_from_raw_parts(
            self.block_hash,
            &self.header,
            self.transactions.clone(),
            self.withdrawals.clone(),
            self.bal.clone(),
        )
    }
}

/// Checks a header against a profile.
pub fn validate_body_header(
    header: &Header,
    profile: N42HeaderProfile,
) -> Result<(), BlockBodyError> {
    let violation =
        |reason: &str| Err(BlockBodyError::HeaderProfile(profile, reason.to_owned()));
    match profile {
        N42HeaderProfile::Ethereum => {
            if header.ommers_hash != alloy_consensus::EMPTY_OMMER_ROOT_HASH {
                return violation("ommers hash is not the empty-list hash");
            }
            if header.extra_data.len() > MAX_HEADER_EXTRA_LEN {
                return violation("extra data exceeds 4096 bytes");
            }
            Ok(())
        }
        N42HeaderProfile::Gov5H2 => validate_gov5_h2_header(header)
            .map(|_| ())
            .map_err(|e| BlockBodyError::HeaderProfile(profile, e.to_string())),
    }
}

/// The body's header alone: the first item of the list, its hash, and
/// nothing else read.
///
/// What a validator needs to identify a body it will not decode — the block
/// hash the proposal named, the number and timestamp consensus keys on. The
/// rest of the body is checked by whoever decodes it; a body whose header is
/// fine and whose transactions are not is refused by the execution layer,
/// which is where the transactions are read on this path.
pub fn decode_block_body_header(
    encoded: &[u8],
    profile: N42HeaderProfile,
) -> Result<(B256, Header), BlockBodyError> {
    let mut payload = encoded;
    let outer = RlpHeader::decode(&mut payload).map_err(|_| BlockBodyError::InvalidRlp)?;
    if !outer.list || outer.payload_length != payload.len() {
        return Err(BlockBodyError::InvalidRlp);
    }
    let header_rlp = take_rlp_item(&mut payload).ok_or(BlockBodyError::InvalidRlp)?;
    let mut header_cursor = header_rlp;
    let header = Header::decode(&mut header_cursor).map_err(|_| BlockBodyError::InvalidRlp)?;
    if !header_cursor.is_empty() {
        return Err(BlockBodyError::InvalidRlp);
    }
    validate_body_header(&header, profile)?;
    Ok((keccak256(header_rlp), header))
}

/// The whole body, with the transactions as bytes.
///
/// `shared` is the same buffer as `encoded` when the caller holds it as
/// shared bytes: the transactions (and the access list) are then slices of
/// it rather than copies. At 163,000 transactions the copies were 163,000
/// allocations and 19 MB per body on every follower — but a slice keeps the
/// whole buffer alive for as long as any transaction lives, so a caller that
/// hands the transactions on to something that outlives the body must pass
/// `None`.
pub fn decode_raw_block_body(
    encoded: &[u8],
    shared: Option<&Bytes>,
    profile: N42HeaderProfile,
) -> Result<RawBlockBody, BlockBodyError> {
    decode_raw_block_body_with(encoded, shared, profile, profile1_body_rules())
}

/// [`decode_raw_block_body`] with profile 1's body rules given (see
/// [`decode_raw_block_body_ref_with`]).
pub fn decode_raw_block_body_with(
    encoded: &[u8],
    shared: Option<&Bytes>,
    profile: N42HeaderProfile,
    profile1: bool,
) -> Result<RawBlockBody, BlockBodyError> {
    decode_raw_block_body_within(encoded, shared, profile, profile1, None)
}

/// [`decode_raw_block_body_with`] within `limits` (see
/// [`decode_raw_block_body_ref_within`]).
pub fn decode_raw_block_body_within(
    encoded: &[u8],
    shared: Option<&Bytes>,
    profile: N42HeaderProfile,
    profile1: bool,
    limits: Option<BodyLimits>,
) -> Result<RawBlockBody, BlockBodyError> {
    let body = decode_raw_block_body_ref_within(encoded, profile, profile1, limits)?;
    let own = |part: &[u8]| match shared {
        Some(whole) => shared_slice(whole, part),
        None => Bytes::copy_from_slice(part),
    };
    Ok(RawBlockBody {
        block_hash: body.block_hash,
        header: body.header,
        transactions: body.transactions.iter().map(|tx| own(tx)).collect(),
        rewards: body.rewards,
        withdrawals: body.withdrawals,
        bal: body.bal.map(own),
    })
}

/// The same body with its transactions left as slices of `encoded`.
///
/// What the execution layer decodes: it copies each transaction's bytes
/// itself, on the worker pool, in the pass that decodes them -- so nothing
/// here has to allocate per transaction, and the ~25 MB buffer `encoded`
/// points into is a reusable one the caller keeps, not a copy made per
/// block. Nothing this returns may outlive `encoded`, which is the point:
/// a slice that did would pin the whole body behind one transaction.
#[derive(Debug)]
pub struct RawBlockBodyRef<'a> {
    /// Keccak of the header RLP, which is the hash the proposal named.
    pub block_hash: B256,
    /// The header, exactly as the producer sealed it.
    pub header: Header,
    /// Each transaction's EIP-2718 bytes, in block order.
    pub transactions: Vec<&'a [u8]>,
    /// gov5's rewards, as sent.
    pub rewards: Vec<(Address, U256)>,
    /// The rewards as the withdrawals this node's execution layer credits.
    pub withdrawals: Vec<Withdrawal>,
    /// The EIP-7928 block access list, when the producer sent one.
    pub bal: Option<&'a [u8]>,
}

/// [`decode_raw_block_body`] without owning anything. See
/// [`RawBlockBodyRef`].
///
/// Under profile 1's body rules ([`set_profile1_body_rules`]) a gov5 body
/// with a verifier entry or a fifth item is refused
/// ([`check_profile1_body_shape`]).
pub fn decode_raw_block_body_ref(
    encoded: &[u8],
    profile: N42HeaderProfile,
) -> Result<RawBlockBodyRef<'_>, BlockBodyError> {
    decode_raw_block_body_ref_with(encoded, profile, profile1_body_rules())
}

/// [`decode_raw_block_body_ref`] with profile 1's body rules given rather
/// than read from the process (`profile1` on: a gov5 body must pass
/// [`check_profile1_body_shape`]).
pub fn decode_raw_block_body_ref_with(
    encoded: &[u8],
    profile: N42HeaderProfile,
    profile1: bool,
) -> Result<RawBlockBodyRef<'_>, BlockBodyError> {
    decode_raw_block_body_ref_within(encoded, profile, profile1, None)
}

/// [`decode_raw_block_body_ref_with`] within the chain's `limits`: the length
/// is checked first, the transactions and the rewards are counted while their
/// lists are read. Without limits (a chain whose gas limit is no constant)
/// the count is bounded by the header's own gas limit, as before.
pub fn decode_raw_block_body_ref_within(
    encoded: &[u8],
    profile: N42HeaderProfile,
    profile1: bool,
    limits: Option<BodyLimits>,
) -> Result<RawBlockBodyRef<'_>, BlockBodyError> {
    if let Some(limits) = limits
        && encoded.len() as u64 > limits.max_bytes
    {
        return Err(BlockBodyError::TooLong { len: encoded.len() as u64, max: limits.max_bytes });
    }
    if profile1 && profile == N42HeaderProfile::Gov5H2 {
        check_profile1_body_shape(encoded)?;
    }
    let mut payload = encoded;
    let outer = RlpHeader::decode(&mut payload).map_err(|_| BlockBodyError::InvalidRlp)?;
    if !outer.list || outer.payload_length != payload.len() {
        return Err(BlockBodyError::InvalidRlp);
    }
    let header_rlp = take_rlp_item(&mut payload).ok_or(BlockBodyError::InvalidRlp)?;
    let mut header_cursor = header_rlp;
    let header = Header::decode(&mut header_cursor).map_err(|_| BlockBodyError::InvalidRlp)?;
    if !header_cursor.is_empty() {
        return Err(BlockBodyError::InvalidRlp);
    }
    validate_body_header(&header, profile)?;

    let transactions_rlp = take_rlp_item(&mut payload).ok_or(BlockBodyError::InvalidRlp)?;
    let mut cursor = transactions_rlp;
    let list = RlpHeader::decode(&mut cursor).map_err(|_| BlockBodyError::InvalidRlp)?;
    if !list.list || list.payload_length != cursor.len() {
        return Err(BlockBodyError::InvalidRlp);
    }
    // No transaction costs less than MIN_TX_GAS, so a block holds at most
    // its gas limit over that; one-byte "transactions" without number made
    // a 64 MiB body tens of millions of slices (audit 2026-10 round 3, R3-N3).
    let gas_limit = limits.map_or(header.gas_limit, |limits| limits.gas_limit);
    let most = gas_limit / MIN_TX_GAS;
    let mut transactions = Vec::with_capacity((cursor.len() / 100).min(most as usize));
    while !cursor.is_empty() {
        let bytes = take_rlp_bytes(&mut cursor).ok_or(BlockBodyError::InvalidRlp)?;
        if bytes.is_empty() {
            return Err(BlockBodyError::InvalidRlp);
        }
        if transactions.len() as u64 >= most {
            return Err(BlockBodyError::TooManyTransactions { gas_limit });
        }
        transactions.push(bytes);
    }

    take_rlp_list_item(&mut payload).ok_or(BlockBodyError::InvalidRlp)?;
    let rewards_rlp = take_rlp_list_item(&mut payload).ok_or(BlockBodyError::InvalidRlp)?;
    let rewards = decode_rewards_within(rewards_rlp, if limits.is_some() { MAX_BODY_REWARDS } else { usize::MAX })?;
    let bal = if payload.is_empty() {
        None
    } else {
        Some(take_rlp_bytes(&mut payload).ok_or(BlockBodyError::InvalidRlp)?)
    };
    if !payload.is_empty() {
        return Err(BlockBodyError::InvalidRlp);
    }
    // The withdrawals root is gov5's rewards commitment; rewards that do not
    // hash to it are not the block's, and would only fail in execution. A
    // block without rewards may carry either spelling of "none": gov5's
    // keccak of nothing, or the empty trie root its resealed history and
    // genesis write.
    if profile == N42HeaderProfile::Gov5H2
        && let Some(root) = header.withdrawals_root
        && root != gov5_rewards_root(rewards.iter().copied())
        && !(rewards.is_empty() && root == alloy_consensus::EMPTY_ROOT_HASH)
    {
        return Err(BlockBodyError::RewardsRootMismatch);
    }
    let withdrawals = rewards_to_withdrawals(&rewards)
        .map_err(|error| BlockBodyError::InvalidRewards(error.to_string()))?;
    Ok(RawBlockBodyRef {
        block_hash: keccak256(header_rlp),
        header,
        transactions,
        rewards,
        withdrawals,
        bal,
    })
}

/// Whether `encoded` is the one body of the block its header names: it decodes
/// ([`decode_raw_block_body_ref_with`], which checks the rewards) and its
/// transactions hash to the header's root. The block hash covers the header
/// alone and says nothing of the body. For the ordered trie root, the only one
/// profile 1 has.
pub fn body_fits_header(encoded: &[u8], profile: N42HeaderProfile, profile1: bool) -> bool {
    decode_bound_block_body(encoded, profile, profile1, None).is_ok()
}

/// The body when it is the one its header names: every list it carries is
/// checked against the header. The transactions hash to the transactions root
/// and the rewards to the withdrawals root; profile 1's shape leaves no other
/// list. An error is the body's and says nothing of the block hash.
pub fn decode_bound_block_body(
    encoded: &[u8],
    profile: N42HeaderProfile,
    profile1: bool,
    limits: Option<BodyLimits>,
) -> Result<RawBlockBodyRef<'_>, BlockBodyError> {
    let body = decode_raw_block_body_ref_within(encoded, profile, profile1, limits)?;
    if alloy_consensus::proofs::ordered_trie_root_encoded(&body.transactions) != body.header.transactions_root {
        return Err(BlockBodyError::TransactionsRootMismatch);
    }
    Ok(body)
}

/// Checks a snapshot bundle's `next-block.rlp` against the header after the
/// snapshot (`header_hash`): canonical block RLP of exactly that header, the
/// transactions and the rewards those of its roots, no ommers, and on profile 1
/// a zero ommers hash, no verifiers and no fifth item. What executing the block
/// gives is for the block after it to say.
pub fn check_next_block(encoded: &[u8], header_hash: B256, profile1: bool) -> Result<RawBlockBody, String> {
    let body = decode_raw_block_body_with(encoded, None, N42HeaderProfile::Gov5H2, profile1).map_err(|err| err.to_string())?;
    if body.block_hash != header_hash {
        return Err(format!("it holds block {} {}, not the block {header_hash} of the next header", body.header.number, body.block_hash));
    }
    // The block has no place for ommers; its header says there are none.
    if profile1 && body.header.ommers_hash != B256::ZERO {
        return Err(format!("its ommers hash is {}, not zero", body.header.ommers_hash));
    }
    if alloy_consensus::proofs::ordered_trie_root_encoded(&body.transactions) != body.header.transactions_root {
        return Err("its transactions do not hash to the header's transactions root".to_owned());
    }
    if body.header.withdrawals_root.is_none() && !body.rewards.is_empty() {
        return Err("it has rewards and its header has no root for them".to_owned());
    }
    if profile1 && encode_block_rlp_raw(&body.header, &body.transactions, &body.rewards, None) != encoded {
        return Err("it is not in canonical RLP".to_owned());
    }
    Ok(body)
}

/// A slice of `whole` for `part`, which must lie inside it.
pub fn shared_slice(whole: &Bytes, part: &[u8]) -> Bytes {
    let start = part.as_ptr() as usize - whole.as_ptr() as usize;
    whole.slice(start..start + part.len())
}

/// The rewards list: `[[address, amount], ...]`.
pub fn decode_rewards(encoded: &[u8]) -> Result<Vec<(Address, U256)>, BlockBodyError> {
    decode_rewards_within(encoded, usize::MAX)
}

/// [`decode_rewards`], reading at most `most` of them.
fn decode_rewards_within(encoded: &[u8], most: usize) -> Result<Vec<(Address, U256)>, BlockBodyError> {
    let mut cursor = encoded;
    let list = RlpHeader::decode(&mut cursor).map_err(|_| BlockBodyError::InvalidRlp)?;
    if !list.list || list.payload_length != cursor.len() {
        return Err(BlockBodyError::InvalidRlp);
    }
    let mut rewards = Vec::new();
    while !cursor.is_empty() {
        if rewards.len() >= most {
            return Err(BlockBodyError::TooManyRewards(most));
        }
        let reward = RewardRlp::decode(&mut cursor)
            .map_err(|error| BlockBodyError::InvalidRewards(error.to_string()))?;
        rewards.push((reward.address, reward.amount));
    }
    Ok(rewards)
}

/// One RLP item — header and payload — as a slice, advancing the cursor.
pub fn take_rlp_item<'a>(cursor: &mut &'a [u8]) -> Option<&'a [u8]> {
    let mut probe = *cursor;
    let header = RlpHeader::decode(&mut probe).ok()?;
    let header_len = cursor.len() - probe.len();
    let total = header_len.checked_add(header.payload_length)?;
    if total > cursor.len() {
        return None;
    }
    let (item, rest) = cursor.split_at(total);
    *cursor = rest;
    Some(item)
}

/// [`take_rlp_item`], refusing anything that is not a list.
pub fn take_rlp_list_item<'a>(cursor: &mut &'a [u8]) -> Option<&'a [u8]> {
    let mut probe = *cursor;
    let header = RlpHeader::decode(&mut probe).ok()?;
    if !header.list {
        return None;
    }
    take_rlp_item(cursor)
}

/// A byte-string item's payload, advancing the cursor.
pub fn take_rlp_bytes<'a>(cursor: &mut &'a [u8]) -> Option<&'a [u8]> {
    let mut probe = *cursor;
    let header = RlpHeader::decode(&mut probe).ok()?;
    if header.list {
        return None;
    }
    let header_len = cursor.len() - probe.len();
    let total = header_len.checked_add(header.payload_length)?;
    if total > cursor.len() {
        return None;
    }
    let (item, rest) = cursor.split_at(total);
    *cursor = rest;
    Some(&item[header_len..])
}

#[cfg(test)]
mod fit_tests {
    use super::*;

    fn header_for(txs: &[Bytes]) -> Header {
        alloy_consensus::Header {
            gas_limit: 480_000_000,
            transactions_root: alloy_consensus::proofs::ordered_trie_root_encoded(txs),
            ..Default::default()
        }
        .into()
    }

    #[test]
    fn only_the_headers_own_transactions_fit() {
        let txs: Vec<Bytes> = (0..300u32).map(|n| Bytes::from(vec![n as u8; 40 + n as usize])).collect();
        let header = header_for(&txs);
        let fits = |txs: &[Bytes]| {
            let body = encode_block_rlp_raw(&header, txs, &[], None);
            body_fits_header(&body, N42HeaderProfile::Ethereum, false)
        };
        assert!(fits(&txs));
        assert!(!fits(&txs[..299]));
        let mut swapped = txs.clone();
        swapped.swap(3, 4);
        assert!(!fits(&swapped));
        assert!(!fits(&[]));
    }
}

#[cfg(test)]
mod txcount_tests {
    use super::*;

    fn body_with(gas_limit: u64, count: usize) -> Vec<u8> {
        let header: Header =
            alloy_consensus::Header { gas_limit, ..Default::default() }.into();
        // One-byte payloads are enough: the cap is checked before any parse.
        let txs = vec![Bytes::from_static(&[0x01]); count];
        encode_block_rlp_raw(&header, &txs, &[], None)
    }

    #[test]
    fn cap_admits_amsterdam_self_transfers_and_refuses_beyond() {
        let gas_limit = 2_100_000u64;
        let old_cap = (gas_limit / 21_000) as usize;
        let new_cap = (gas_limit / 12_000) as usize;
        let body = body_with(gas_limit, old_cap + 1);
        let ok = decode_raw_block_body_ref(&body, N42HeaderProfile::Ethereum)
            .expect("gasLimit/21000+1 self-transfers at 12,000 gas fit");
        assert_eq!(ok.transactions.len(), old_cap + 1);
        let body = body_with(gas_limit, new_cap);
        decode_raw_block_body_ref(&body, N42HeaderProfile::Ethereum).expect("exactly the cap");
        let body = body_with(gas_limit, new_cap + 1);
        let err = decode_raw_block_body_ref(&body, N42HeaderProfile::Ethereum).unwrap_err();
        assert!(matches!(err, BlockBodyError::TooManyTransactions { .. }));
    }

    const LIMITS: BodyLimits = BodyLimits { gas_limit: 30_000_000, max_bytes: 1 << 20 };

    fn read(body: &[u8]) -> Result<usize, BlockBodyError> {
        decode_raw_block_body_ref_within(body, N42HeaderProfile::Ethereum, false, Some(LIMITS)).map(|body| body.transactions.len())
    }

    /// 30M gas of the cheapest transactions there are fits, one more does not.
    #[test]
    fn the_count_is_bounded_by_the_chains_gas_limit() {
        let most = LIMITS.max_transactions() as usize;
        assert_eq!(most, 2_500);
        assert_eq!(read(&body_with(LIMITS.gas_limit, most)), Ok(most));
        assert_eq!(
            read(&body_with(LIMITS.gas_limit, most + 1)),
            Err(BlockBodyError::TooManyTransactions { gas_limit: LIMITS.gas_limit })
        );
    }

    /// What the header says of its gas limit moves the bound neither way.
    #[test]
    fn the_headers_gas_limit_does_not_move_the_bound() {
        let most = LIMITS.max_transactions() as usize;
        for claimed in [0, 21_000, u64::MAX] {
            assert_eq!(read(&body_with(claimed, most)), Ok(most));
            assert!(matches!(read(&body_with(claimed, most + 1)), Err(BlockBodyError::TooManyTransactions { .. })));
        }
    }

    #[test]
    fn the_length_is_bounded_before_anything_is_read() {
        let body = body_with(LIMITS.gas_limit, 3);
        let read = |max_bytes: usize| {
            let limits = BodyLimits { max_bytes: max_bytes as u64, ..LIMITS };
            decode_raw_block_body_ref_within(&body, N42HeaderProfile::Ethereum, false, Some(limits)).map(|_| ())
        };
        assert_eq!(read(body.len()), Ok(()));
        let (len, max) = (body.len() as u64, body.len() as u64 - 1);
        assert_eq!(read(body.len() - 1), Err(BlockBodyError::TooLong { len, max }));
        let junk = vec![0xff; LIMITS.max_bytes as usize + 1];
        assert!(matches!(
            decode_raw_block_body_ref_within(&junk, N42HeaderProfile::Ethereum, false, Some(LIMITS)),
            Err(BlockBodyError::TooLong { .. })
        ));
    }

    #[test]
    fn the_rewards_are_bounded_while_they_are_read() {
        let header: Header = alloy_consensus::Header { gas_limit: LIMITS.gas_limit, ..Default::default() }.into();
        let read = |count: usize| {
            let rewards = vec![(Address::repeat_byte(1), U256::from(1_000_000_000u64)); count];
            let body = encode_block_rlp_raw(&header, &[], &rewards, None);
            decode_raw_block_body_ref_within(&body, N42HeaderProfile::Ethereum, false, Some(LIMITS)).map(|body| body.rewards.len())
        };
        assert_eq!(read(MAX_BODY_REWARDS), Ok(MAX_BODY_REWARDS));
        assert_eq!(read(MAX_BODY_REWARDS + 1), Err(BlockBodyError::TooManyRewards(MAX_BODY_REWARDS)));
    }

    #[test]
    fn a_body_that_is_not_its_headers_is_told_apart() {
        let txs = [Bytes::from_static(&[1]), Bytes::from_static(&[2])];
        let header: Header = alloy_consensus::Header {
            gas_limit: LIMITS.gas_limit,
            transactions_root: alloy_consensus::proofs::ordered_trie_root_encoded(&txs),
            ..Default::default()
        }
        .into();
        let read = |txs: &[Bytes]| {
            let body = encode_block_rlp_raw(&header, txs, &[], None);
            decode_bound_block_body(&body, N42HeaderProfile::Ethereum, false, Some(LIMITS)).map(|body| body.transactions.len())
        };
        assert_eq!(read(&txs), Ok(2));
        assert_eq!(read(&txs[..1]), Err(BlockBodyError::TransactionsRootMismatch));
    }
}

#[cfg(test)]
mod profile1_body_tests {
    use super::*;

    /// `[header, txs, verifiers, rewards(, slot 5)]` with the given verifier
    /// list payload and fifth item, over a default header.
    fn body(verifier_items: &[u8], slot5: Option<&[u8]>) -> Vec<u8> {
        let header: Header = alloy_consensus::Header { gas_limit: 30_000_000, ..Default::default() }.into();
        let mut items = Vec::new();
        header.encode(&mut items);
        RlpHeader { list: true, payload_length: 0 }.encode(&mut items);
        RlpHeader { list: true, payload_length: verifier_items.len() }.encode(&mut items);
        items.extend_from_slice(verifier_items);
        RlpHeader { list: true, payload_length: 0 }.encode(&mut items);
        if let Some(raw) = slot5 {
            items.extend_from_slice(raw);
        }
        let mut out = Vec::new();
        RlpHeader { list: true, payload_length: items.len() }.encode(&mut out);
        out.extend_from_slice(&items);
        out
    }

    /// A 48-byte BLS key as an RLP string: a well-formed verifier entry.
    fn well_formed_verifier() -> Vec<u8> {
        let mut out = Vec::new();
        Bytes::from(vec![0xa5; 48]).encode(&mut out);
        out
    }

    #[test]
    fn the_wire_length_is_the_encoding_length() {
        let header: Header = alloy_consensus::Header { gas_limit: 30_000_000, number: 7, ..Default::default() }.into();
        let txs = vec![Bytes::from(vec![0x02; 120]), Bytes::from_static(&[0x01]), Bytes::from(vec![0x7f; 70_000])];
        let rewards = vec![(Address::repeat_byte(1), U256::from(10u64).pow(U256::from(18u64))), (Address::repeat_byte(2), U256::from(1u64))];
        for (txs, rewards) in [(&txs[..], &rewards[..]), (&[][..], &[][..]), (&txs[..1], &rewards[..1])] {
            assert_eq!(gov5_wire_len(&header, txs, rewards), encode_block_rlp_raw(&header, txs, rewards, None).len());
        }
    }

    #[test]
    fn a_compact_body_is_refused_on_profile_1_before_it_is_read() {
        for bytes in [&b""[..], b"N42C\x01junk"] {
            assert_eq!(
                crate::decode_compact_body_header_with(bytes, N42HeaderProfile::Gov5H2, true).map(|_| ()),
                Err(BlockBodyError::Profile1Compact)
            );
            assert!(matches!(
                crate::decode_compact_body_with(bytes, N42HeaderProfile::Gov5H2, true),
                Err(BlockBodyError::Profile1Compact)
            ));
            assert_ne!(
                crate::decode_compact_body_header_with(bytes, N42HeaderProfile::Gov5H2, false).map(|_| ()),
                Err(BlockBodyError::Profile1Compact)
            );
        }
    }

    #[test]
    fn a_four_item_body_with_no_verifiers_passes() {
        let wire = body(&[], None);
        check_profile1_body_shape(&wire).expect("four items, no verifiers");
        decode_raw_block_body_ref_with(&wire, N42HeaderProfile::Ethereum, true).expect("decodes");
    }

    #[test]
    fn a_well_formed_verifier_is_refused() {
        let wire = body(&well_formed_verifier(), None);
        assert_eq!(check_profile1_body_shape(&wire), Err(BlockBodyError::Profile1Verifiers(1)));
        // The gov5 decode refuses it before reading the header.
        assert_eq!(
            decode_raw_block_body_ref_with(&wire, N42HeaderProfile::Gov5H2, true).unwrap_err(),
            BlockBodyError::Profile1Verifiers(1)
        );
    }

    #[test]
    fn a_malformed_verifier_is_refused_as_a_verifier() {
        // A list header promising more than the entry holds: still an entry.
        let wire = body(&[0xb8, 0x40, 0x01], None);
        assert_eq!(check_profile1_body_shape(&wire), Err(BlockBodyError::Profile1Verifiers(1)));
    }

    #[test]
    fn an_explicit_empty_slot_five_is_refused_by_presence() {
        let wire = body(&[], Some(&[0x80]));
        assert_eq!(check_profile1_body_shape(&wire), Err(BlockBodyError::Profile1SlotFive));
        assert_eq!(
            decode_raw_block_body_ref_with(&wire, N42HeaderProfile::Gov5H2, true).unwrap_err(),
            BlockBodyError::Profile1SlotFive
        );
    }

    #[test]
    fn a_non_empty_slot_five_is_refused() {
        let wire = body(&[], Some(&[0x84, 1, 2, 3, 4]));
        assert_eq!(check_profile1_body_shape(&wire), Err(BlockBodyError::Profile1SlotFive));
    }

    #[test]
    fn off_profile_1_slot_five_is_the_access_list_and_verifiers_are_skipped() {
        let wire = body(&well_formed_verifier(), Some(&[0x84, 1, 2, 3, 4]));
        let decoded = decode_raw_block_body_ref_with(&wire, N42HeaderProfile::Ethereum, false).expect("decodes off profile 1");
        assert_eq!(decoded.bal, Some(&[1u8, 2, 3, 4][..]));
        // The process switch is off by default: the plain decode is today's.
        assert!(!profile1_body_rules());
        decode_raw_block_body_ref(&wire, N42HeaderProfile::Ethereum).expect("the default decode");
    }
}
