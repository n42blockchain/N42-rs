// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The checks of a handover file against the member that is to take it.

use alloy_primitives::{Bytes, B256};
use n42_h2_consensus::{decode_raw_block_body_ref_with, header_view, N42HeaderProfile};
use n42_h2_primitives::consensus::QuorumCertificate;

use super::format::{decode_qc, BlockEntry, ChainPart, LockBlock};
use super::{Domain, Handover, HandoverError, Member};

/// A file whose every claim was checked for one member.
#[derive(Debug, Clone)]
pub struct Verified {
    /// S: the highest view the key signed anything in.
    pub signed_up_to: u64,
    /// L.
    pub lock: QuorumCertificate,
    /// The domain L verified in.
    pub domain: Domain,
    /// The highest known commit.
    pub commit: Option<Commit>,
    /// Where L's block is.
    pub lock_block: LockBlock,
    /// The blocks, lowest first; the last one is L's. Their bodies are read
    /// one at a time ([`Handover::block`]).
    pub blocks: Vec<BlockEntry>,
    /// The block on which the member has halted.
    pub halted_execution: Option<HaltedBlock>,
}

/// The block on which the member that gave the file has halted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HaltedBlock {
    /// Its hash.
    pub block: B256,
    /// Its height.
    pub height: u64,
    /// The commit certificate that names it, verified, if the file has one.
    pub qc: Option<QuorumCertificate>,
}

/// The highest known commit of the file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Commit {
    /// Its certificate.
    pub qc: QuorumCertificate,
    /// Its block's number, if the file says.
    pub height: Option<u64>,
}

/// A block of the file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandedBlock {
    /// Its number.
    pub number: u64,
    /// Its hash.
    pub hash: B256,
    /// Its parent.
    pub parent: B256,
    /// The view in its header.
    pub view: u64,
    /// The wire body (`[header, txs, verifiers, rewards(, bal)]`).
    pub body: Bytes,
}

impl Handover {
    /// Checks the file for `member`: chain, genesis, set, index and key; the
    /// lock in the domain it names and in no other; the commit, not above the
    /// lock; the blocks, each against its hash, as one chain that ends in the
    /// lock's block and, where the file says so, begins above the commit.
    pub fn verify(&self, member: &Member) -> Result<Verified, HandoverError> {
        let file = &self.file;
        let same = |field, there: String, here: String| {
            if there == here { Ok(()) } else { Err(HandoverError::Foreign { field, there, here }) }
        };
        same("the chain id", file.chain_id.to_string(), member.identity.chain_id.to_string())?;
        same("the genesis hash", file.genesis_hash.to_string(), member.identity.genesis_hash.to_string())?;
        same("the validator set", file.validator_set_hash.to_string(), member.validator_set_hash().to_string())?;
        same("the member index", file.member_index.to_string(), member.index.to_string())?;
        same("the public key", file.public_key.to_string(), Bytes::from(member.public_key()?.to_bytes().to_vec()).to_string())?;

        let lock = decode_qc(&file.lock.qc, member.validators.len()).map_err(HandoverError::Lock)?;
        if lock.view != file.lock.view {
            return Err(HandoverError::Lock(format!("its view is {}, the file says {}", lock.view, file.lock.view)));
        }
        let domain = member.domain_of(&lock)?;
        if domain != file.lock.domain {
            return Err(HandoverError::Lock(format!("it verifies as {domain:?}, the file says {:?}", file.lock.domain)));
        }
        same("the epoch", file.epoch.to_string(), member.epoch(lock.view).to_string())?;
        let commit = self.commit(member, &lock)?;
        let halted_execution = self.halted_execution(member, commit.as_ref())?;

        let mut below: Option<HandedBlock> = None;
        for entry in &file.blocks {
            let block = self.block(member, entry)?;
            if below.is_none() {
                self.check_lowest(member, &block, commit.as_ref())?;
            }
            if let Some(below) = &below
                && (block.parent != below.hash || Some(block.number) != below.number.checked_add(1) || block.view <= below.view)
            {
                return Err(HandoverError::Block { hash: block.hash, reason: format!("it is not a child of {}", below.hash) });
            }
            // The body is not kept: only one is in memory at a time.
            below = Some(HandedBlock { body: Bytes::new(), ..block });
        }
        if let Some(last) = &below {
            let refuse = |reason: String| Err(HandoverError::Block { hash: last.hash, reason });
            if last.hash != lock.block_hash {
                return refuse(format!("the last block is not the lock's, {}", lock.block_hash));
            }
            // A block is certified in the view it was proposed in, or in a
            // later one that proposes it again.
            if last.view > lock.view {
                return refuse(format!("its view {} is above the lock's, {}", last.view, lock.view));
            }
        }
        Ok(Verified { signed_up_to: file.signed_up_to, lock, domain, commit, lock_block: file.lock_block, blocks: file.blocks.clone(), halted_execution })
    }

    /// Checks the commit: its certificate, and that it is not above the lock.
    fn commit(&self, member: &Member, lock: &QuorumCertificate) -> Result<Option<Commit>, HandoverError> {
        let refuse = |reason: String| Err(HandoverError::Commit(reason));
        let committed = self.file.lock_block == LockBlock::Committed;
        let Some(entry) = &self.file.commit else { return Ok(None) };
        let qc = decode_qc(&entry.qc, member.validators.len()).map_err(HandoverError::Commit)?;
        if (qc.view, qc.block_hash) != (entry.view, entry.hash) {
            return refuse(format!("its certificate is of view {} on {}, not as the file says", qc.view, qc.block_hash));
        }
        if member.domain_of(&qc)? != Domain::Commit {
            return refuse("its certificate is no commit certificate".to_owned());
        }
        if qc.view > lock.view {
            return refuse(format!("its view {} is above the lock's, {}", qc.view, lock.view));
        }
        if qc.view == lock.view && qc.block_hash != lock.block_hash {
            return refuse(format!("view {} has two certified blocks, {} and the lock's {}", qc.view, qc.block_hash, lock.block_hash));
        }
        if committed != (qc.block_hash == lock.block_hash) {
            return refuse(format!("lock_block is {:?} and the lock's block is {}", self.file.lock_block, lock.block_hash));
        }
        Ok(Some(Commit { qc, height: entry.height }))
    }

    /// Checks the block of the halt, which is a committed one: its certificate, and
    /// that both fit the commit.
    fn halted_execution(&self, member: &Member, commit: Option<&Commit>) -> Result<Option<HaltedBlock>, HandoverError> {
        let Some(halt) = &self.file.halted_execution else { return Ok(None) };
        let refuse = |reason: &str| Err(HandoverError::Block { hash: halt.block, reason: reason.to_owned() });
        if halt.height == 0 {
            return refuse("the member has halted on it, and the genesis block is refused by nobody");
        }
        let qc = match &halt.qc {
            Some(qc) => Some(decode_qc(qc, member.validators.len()).map_err(HandoverError::Commit)?),
            None => None,
        };
        if let Some(qc) = &qc {
            member.check_commit_of(qc, halt.block)?;
            if commit.is_some_and(|commit| (commit.qc.view == qc.view) != (commit.qc.block_hash == halt.block)) {
                return refuse("the member has halted on it, and its certificate does not fit the commit of the file");
            }
        }
        if let Some(commit) = commit
            && let Some(height) = commit.height
            && (halt.height == height) != (halt.block == commit.qc.block_hash)
        {
            return refuse("the member has halted on it, and it does not fit the commit of the file");
        }
        Ok(Some(HaltedBlock { block: halt.block, height: halt.height, qc }))
    }

    /// Checks the lowest block against the commit, or against the genesis block
    /// on a chain that has committed nothing.
    fn check_lowest(&self, member: &Member, block: &HandedBlock, commit: Option<&Commit>) -> Result<(), HandoverError> {
        let refuse = |reason: String| Err(HandoverError::Block { hash: block.hash, reason });
        let (hash, height) = commit.map_or((member.identity.genesis_hash, Some(0)), |commit| (commit.qc.block_hash, commit.height));
        if let Some(height) = height
            && block.number <= height
        {
            return refuse(format!("its number {} is not above the commit's, {height}", block.number));
        }
        if self.file.chain == ChainPart::Whole {
            if block.parent != hash {
                return refuse(format!("the chain is said to be whole and does not begin above {hash}"));
            }
            if height.is_some_and(|height| block.number.checked_sub(1) != Some(height)) {
                return refuse(format!("its number {} does not follow the commit's", block.number));
            }
        }
        Ok(())
    }

    /// Reads a block of the file and checks it against its entry.
    pub fn block(&self, member: &Member, entry: &BlockEntry) -> Result<HandedBlock, HandoverError> {
        let raw = self.block_file(entry)?;
        let refuse = |reason: String| HandoverError::Block { hash: entry.hash, reason };
        let reply = n42_h2_net::rpc::decode_block_reply(&raw, n42_h2_net::max_block_chunk()).map_err(refuse)?;
        if reply.fork_digest != member.identity.genesis_hash.as_slice()[..4] {
            return Err(refuse("it names another chain's fork digest".to_owned()));
        }
        let block = check_body(member, entry.hash, reply.rlp)?;
        if block.number != entry.number {
            return Err(refuse(format!("its number is {}, the file says {}", block.number, entry.number)));
        }
        Ok(block)
    }
}

impl Verified {
    /// Checks the operator's floor `F`: `F >= VAT(S)` and `F >= VAT(V)`.
    pub fn check_floor(&self, member: &Member, floor: u64) -> Result<(), HandoverError> {
        for (view, what) in [(self.signed_up_to, "the highest view the key signed in"), (self.lock.view, "the lock's")] {
            let least = member.view_after_tc(view)?;
            if floor < least {
                return Err(HandoverError::FloorTooLow { floor, least, view, what });
            }
        }
        Ok(())
    }

    /// Checks a certificate (H2 SSZ form) that the operator gives in place of
    /// the lock: it verifies, and its view is not below the lock's.
    pub fn check_replacement(&self, member: &Member, qc: &[u8]) -> Result<(QuorumCertificate, Domain), HandoverError> {
        let qc = decode_qc(qc, member.validators.len()).map_err(HandoverError::Lock)?;
        let domain = member.domain_of(&qc)?;
        if qc.view < self.lock.view {
            return Err(HandoverError::ReplacementBelowLock { view: qc.view, lock: self.lock.view });
        }
        if qc.view == self.lock.view && qc.block_hash != self.lock.block_hash {
            return Err(HandoverError::Lock(format!("the replacement certifies another block of the lock's view {}", qc.view)));
        }
        Ok((qc, domain))
    }
}

/// Checks that `body` is the whole wire body of `hash`.
pub(super) fn check_body(member: &Member, hash: B256, body: Bytes) -> Result<HandedBlock, HandoverError> {
    let refuse = |reason: String| HandoverError::Block { hash, reason };
    let (number, parent, view) = {
        // Also checks the rewards against the header.
        let block = decode_raw_block_body_ref_with(&body, N42HeaderProfile::Gov5H2, member.profile1)
            .map_err(|err| refuse(err.to_string()))?;
        if block.block_hash != hash {
            return Err(refuse(format!("the body is of block {}", block.block_hash)));
        }
        let root = || alloy_consensus::proofs::ordered_trie_root_encoded(&block.transactions);
        if !member.frame_blocks && root() != block.header.transactions_root {
            return Err(refuse("the transactions are not the header's".to_owned()));
        }
        let view = header_view(&block.header).map_err(|err| refuse(err.to_string()))?;
        (block.header.number, block.header.parent_hash, view)
    };
    Ok(HandedBlock { number, hash, parent, view, body })
}
