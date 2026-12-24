// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The handover file of a sealed validator directory: what a key signed, what it
//! is locked on and the highest commit it knows, for a planned move to a new
//! directory in which nothing is lost.
//!
//! * [`format`](self::format) is the file: strict JSON, and one file per block;
//! * [`export`] writes it. It only reads the sealed directory, and marks it as
//!   one that is never started again;
//! * `seal` is what the sealed directory says of its file: which one it gave,
//!   and which directory took it;
//! * [`Handover::read`] and [`Handover::verify`] check it for a member;
//! * [`second_look`] compares the sealed directory with the file again; the
//!   start does so by itself;
//! * [`halt`] is the execution halt of the member that gave the file, which goes
//!   on in the new directory;
//! * [`start`] is the new directory's first start. One directory takes the
//!   file, no second one.
//!
//! The file is not a copy of the vote record. It can raise a vote floor and a
//! lock, nothing else.

pub mod export;
pub mod format;
pub mod halt;
pub mod holders;
pub(crate) mod seal;
pub mod start;
pub mod verify;

use std::path::{Path, PathBuf};

use alloy_primitives::B256;
use n42_h2_consensus::protocol::quorum::{
    verify_commit_qc_with_profile, verify_qc_with_profile, ConsensusSigningProfile,
};
use n42_h2_consensus::ValidatorSet;
use n42_h2_primitives::bls::BlsPublicKey;
use n42_h2_primitives::consensus::{H2V4ChainIdentity, QuorumCertificate};
use sha2::{Digest as _, Sha256};

use crate::persistence::{StoreError, StoreMember};

pub use export::{export, export_halted, second_look, Exported};
pub use format::{Domain, Handover, HandoverFile};
pub use verify::{Commit, Verified};

/// The member a file is written for or taken by, and its chain. Everything
/// comes from the genesis and the operator's index; no secret key is needed.
#[derive(Debug, Clone)]
pub struct Member {
    /// Chain id and genesis hash.
    pub identity: H2V4ChainIdentity,
    /// How the chain's certificates are signed.
    pub signing: ConsensusSigningProfile,
    /// The validator set, in the order of a certificate's bitmap.
    pub validators: ValidatorSet,
    /// The member's index in it.
    pub index: u32,
    /// The chain's leader tenure.
    pub tenure: u64,
    /// The first TC view that rotate-on-timeout applies to.
    pub rotate_from: Option<u64>,
    /// The chain's epoch length in views, 0 for none.
    pub epoch_length: u64,
    /// Whether profile 1's body rules apply.
    pub profile1: bool,
    /// Whether a header's transactions root is not the ordered trie over the
    /// transactions (`frameBlocks`); it is not checked then.
    pub frame_blocks: bool,
}

impl Member {
    /// The member's public key.
    pub fn public_key(&self) -> Result<&BlsPublicKey, HandoverError> {
        self.validators.get_public_key(self.index).map_err(|_| HandoverError::NoSuchMember {
            index: self.index,
            members: self.validators.len(),
        })
    }

    /// The hash of the validator set: SHA-256 over `n42-validator-set-v1`, the
    /// chain id (u64), the genesis hash, the number of members (u32), both
    /// integers big-endian, and every compressed public key (48 bytes) in the
    /// order of a certificate's bitmap.
    pub fn validator_set_hash(&self) -> B256 {
        let mut hash = Sha256::new();
        hash.update(b"n42-validator-set-v1");
        hash.update(self.identity.chain_id.to_be_bytes());
        hash.update(self.identity.genesis_hash);
        hash.update(self.validators.len().to_be_bytes());
        for key in self.validators.all_public_keys() {
            hash.update(key.to_bytes());
        }
        B256::from(<[u8; 32]>::from(hash.finalize()))
    }

    /// The epoch a view belongs to: `(view - 1) / epochLength` of the genesis,
    /// 0 on a chain without epochs. One fixed set does not change it.
    pub const fn epoch(&self, view: u64) -> u64 {
        match view.saturating_sub(1).checked_div(self.epoch_length) {
            Some(epoch) => epoch,
            None => 0,
        }
    }

    /// The view a TC of `view` enters (`VAT`).
    pub fn view_after_tc(&self, view: u64) -> Result<u64, HandoverError> {
        Ok(self.store_member()?.view_after_tc(view))
    }

    /// Whom the records of a halt have to name.
    pub(crate) fn holder(&self) -> Result<crate::safety_halt::Holder, HandoverError> {
        Ok(crate::safety_halt::Holder {
            chain_id: self.identity.chain_id,
            genesis_hash: self.identity.genesis_hash,
            validator: alloy_primitives::hex::encode(self.public_key()?.to_bytes()),
        })
    }

    pub(crate) fn store_member(&self) -> Result<StoreMember, HandoverError> {
        Ok(StoreMember {
            key: self.public_key()?.clone(),
            tenure: self.tenure,
            rotate_from: self.rotate_from,
            epoch_length: self.epoch_length,
            profile1: self.profile1,
            only_validator: self.validators.len() == 1,
        })
    }

    /// The one domain `qc` verifies in. The placeholder of the genesis block
    /// verifies in none.
    pub fn domain_of(&self, qc: &QuorumCertificate) -> Result<Domain, HandoverError> {
        let prepare = verify_qc_with_profile(qc, &self.validators, self.signing);
        let commit = verify_commit_qc_with_profile(qc, &self.validators, &B256::ZERO, self.signing);
        match (prepare, commit) {
            (Ok(()), Err(_)) => Ok(Domain::Prepare),
            (Err(_), Ok(())) => Ok(Domain::Commit),
            (Ok(()), Ok(())) => Err(HandoverError::QcInBothDomains { view: qc.view }),
            (Err(err), Err(_)) => Err(HandoverError::QcDoesNotVerify { view: qc.view, reason: err.to_string() }),
        }
    }

    /// Checks that `qc` is a commit certificate of `block` itself.
    pub fn check_commit_of(&self, qc: &QuorumCertificate, block: B256) -> Result<(), HandoverError> {
        if qc.block_hash != block {
            return Err(HandoverError::Commit(format!("the certificate names block {}, not {block}", qc.block_hash)));
        }
        if self.domain_of(qc)? != Domain::Commit {
            return Err(HandoverError::Commit(format!("the certificate of block {block} is no commit certificate")));
        }
        Ok(())
    }
}

/// Why a file is not written or not taken.
#[derive(Debug, thiserror::Error)]
pub enum HandoverError {
    /// A file or directory could not be used.
    #[error("{path}: {source}")]
    Io {
        /// The file.
        path: PathBuf,
        /// The error.
        source: std::io::Error,
    },
    /// The file named in the command cannot be read.
    #[error(
        "{source}: the handover file {path} is named in the command and cannot be read as one. If the start with it is over here (its log \
         said `lock         : view …, written`), take --consensus.handover, --consensus.handover-sealed and --consensus.handover-qc out of \
         the command; if not, give the file where it can be read"
    )]
    Unreadable {
        /// The file.
        path: PathBuf,
        /// Why.
        source: Box<Self>,
    },
    /// The index is not in the validator set.
    #[error("member index {index}: the validator set has {members} members")]
    NoSuchMember {
        /// The index.
        index: u32,
        /// The size of the set.
        members: u32,
    },
    /// A process uses the directory.
    #[error("{dir} is in use: {holders}. Stop the member first; the file must be final")]
    InUse {
        /// The sealed directory.
        dir: PathBuf,
        /// The processes and what they hold.
        holders: String,
    },
    /// The processes of the directory's owner cannot be looked at.
    #[error("{dir} belongs to uid {owner}: run this as that user or as root, or a process that uses the directory cannot be seen")]
    NotOwner {
        /// The sealed directory.
        dir: PathBuf,
        /// Its owner.
        owner: u32,
    },
    /// The vote record or the checkpoint cannot be read as one.
    #[error("the consensus directory: {0}")]
    Store(#[from] StoreError),
    /// The directory does not show what the key signed.
    #[error("no handover from this directory: {0}")]
    NotWhole(String),
    /// No lock that a certificate proves.
    #[error("no handover from this directory: it holds no lock, no commit and no entry certificate above the genesis block")]
    NoLock,
    /// No signature of the member's key.
    #[error(
        "no handover from this directory: it shows no signature of this member's key (no vote, commit vote, Timeout or proposal), and an \
         empty record does not show that there was none. The way out is a new, empty directory with a vote floor above every view the \
         key may have signed in. {}",
        crate::persistence::HOW_TO_WORK_OUT_A_FLOOR
    )]
    NoSignature,
    /// A floor that the lock has not passed.
    #[error(
        "no handover from this directory: its vote floor is {floor} and its lock is of view {lock}. The lock has to be above the floor: \
         below it, a lock may have been lost with an earlier record"
    )]
    FloorNotPassed {
        /// The floor.
        floor: u64,
        /// The lock's view.
        lock: u64,
    },
    /// The condition on the logs does not hold.
    #[error("no handover from this directory: {0}")]
    Logs(String),
    /// The QC verifies in no domain.
    #[error("the certificate of view {view} does not verify: {reason}")]
    QcDoesNotVerify {
        /// Its view.
        view: u64,
        /// The first domain's error.
        reason: String,
    },
    /// The QC verifies in both domains, which no certificate can.
    #[error("the certificate of view {view} verifies in both domains")]
    QcInBothDomains {
        /// Its view.
        view: u64,
    },
    /// The file is not a handover file of this version.
    #[error("not a handover file: {0}")]
    Format(String),
    /// A field names another chain or member.
    #[error("the handover file is not for this member: {field} is {there}, here it is {here}")]
    Foreign {
        /// The field.
        field: &'static str,
        /// Its value in the file.
        there: String,
        /// The member's own.
        here: String,
    },
    /// The lock in the file is not what it says.
    #[error("the lock in the handover file: {0}")]
    Lock(String),
    /// The commit in the file is not what it says.
    #[error("the commit in the handover file: {0}")]
    Commit(String),
    /// A block is not what the file says.
    #[error("block {hash} of the handover file: {reason}")]
    Block {
        /// The block.
        hash: B256,
        /// What is wrong.
        reason: String,
    },
    /// The operator's floor is below what the key signed.
    #[error("vote floor {floor} refused: the handover file needs at least {least} (the view after a timeout of view {view}, {what})")]
    FloorTooLow {
        /// The floor given.
        floor: u64,
        /// The least one.
        least: u64,
        /// The view it comes from.
        view: u64,
        /// Which view that is.
        what: &'static str,
    },
    /// A replacement certificate below the lock.
    #[error("the replacement certificate is of view {view}, below the lock of view {lock}")]
    ReplacementBelowLock {
        /// Its view.
        view: u64,
        /// The lock's view.
        lock: u64,
    },
    /// A start with the file is not possible in this directory.
    #[error("no start with the handover file: {0}")]
    Start(String),
    /// The sealed directory gave another file, and gives no second one.
    #[error("no handover from this directory: it gave the handover file of SHA-256 {given}, and an export made now is another one. Use that file")]
    OtherFile {
        /// The SHA-256 of the first file.
        given: B256,
    },
    /// The file has been taken.
    #[error("no handover from this directory: a start has taken its handover file (handover-used is there). The file is for that one new directory")]
    Used,
    /// The sealed directory is no longer what the file was made from.
    #[error("the sealed directory has changed since the handover file was written ({0}): it was started again. No start with this file")]
    Changed(String),
}

fn io(path: &Path) -> impl FnOnce(std::io::Error) -> HandoverError + '_ {
    move |source| HandoverError::Io { path: path.to_owned(), source }
}

fn sha256(bytes: &[u8]) -> B256 {
    B256::from(<[u8; 32]>::from(Sha256::digest(bytes)))
}

#[cfg(test)]
mod tests;
