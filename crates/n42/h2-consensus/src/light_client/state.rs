// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Light client proof v1 §4.9: state entries proven against a final
//! header's `stateRoot` with gov5's QMDB v2 membership proofs.
//!
//! ```text
//! StateEntry := anchor u16 ‖ kind u8 (1 account, 2 storage) ‖ address 20
//!   ‖ [slot 32, if kind = 2] ‖ proof_len u32 ‖ proof (QMDB v2 proof bytes)
//! ```
//!
//! `headers[anchor].stateRoot` is the state after block `number - 1`
//! (deferred execution at depth 1). QMDB proves membership only: a key
//! without a proof is unknown, never zero or absent.

use alloy_primitives::{Address, B256};
use n42_twig_core::qmdb_compat::{
    decode_gov5_account_value, gov5_account_key, gov5_storage_key, Gov5AccountValue, QmdbProof,
};
use n42_twig_core::TWIG_SIZE;

use super::{LightClientError, LightClientErrorTag};
use crate::header_profile::N42Header;

/// What a state entry proves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StateKind {
    /// An account's `MarshalV2` leaf.
    Account,
    /// A storage slot's 32-byte value.
    Storage(B256),
}

/// One state entry as the proof carries it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateEntry {
    /// An index into the chain's headers.
    pub anchor: u16,
    /// The address.
    pub address: Address,
    /// Account or storage (with its slot).
    pub kind: StateKind,
    /// The QMDB v2 proof bytes.
    pub proof: Vec<u8>,
}

impl StateEntry {
    /// Appends the entry's encoding.
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.anchor.to_le_bytes());
        match self.kind {
            StateKind::Account => out.push(1),
            StateKind::Storage(_) => out.push(2),
        }
        out.extend_from_slice(self.address.as_slice());
        if let StateKind::Storage(slot) = self.kind {
            out.extend_from_slice(slot.as_slice());
        }
        out.extend_from_slice(&(self.proof.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.proof);
    }

    /// The QMDB key: `Blake3(address)` or `Blake3(address ‖ slot)`.
    pub fn key(&self) -> [u8; 32] {
        match self.kind {
            StateKind::Account => gov5_account_key(&self.address.0 .0),
            StateKind::Storage(slot) => gov5_storage_key(&self.address.0 .0, &slot.0),
        }
    }
}

/// A proven value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StateValue {
    /// An account, decoded from its `MarshalV2` leaf.
    Account(Gov5AccountValue),
    /// A storage slot's value, 32 bytes big-endian.
    Storage(B256),
}

/// A state value proven against a final header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProvenState {
    /// The entry's anchor index.
    pub anchor: u16,
    /// The anchor header's number: the value is the state after block
    /// `anchor_number - 1`.
    pub anchor_number: u64,
    /// The address.
    pub address: Address,
    /// The slot, for storage.
    pub slot: Option<B256>,
    /// The value.
    pub value: StateValue,
    /// The leaf's raw value bytes.
    pub raw: Vec<u8>,
}

fn format(reason: impl Into<String>) -> LightClientError {
    LightClientError::format(reason)
}

fn state(reason: impl Into<String>) -> LightClientError {
    LightClientError::new(LightClientErrorTag::State, reason)
}

fn take<'a>(rest: &mut &'a [u8], n: usize, what: &str) -> Result<&'a [u8], LightClientError> {
    if rest.len() < n {
        return Err(format(format!("truncated at {what}")));
    }
    let (head, tail) = rest.split_at(n);
    *rest = tail;
    Ok(head)
}

/// Reads `state_count u16 ‖ entries` off the front of `rest` (§4.3: the
/// framing only; an entry's proof is decoded in §4.9).
pub(super) fn decode_entries(rest: &mut &[u8]) -> Result<Vec<StateEntry>, LightClientError> {
    let count = u16::from_le_bytes(take(rest, 2, "state_count")?.try_into().unwrap_or_default());
    let mut entries = Vec::with_capacity(count.min(64) as usize);
    for i in 0..count {
        let anchor = u16::from_le_bytes(take(rest, 2, "anchor")?.try_into().unwrap_or_default());
        let kind = take(rest, 1, "kind")?[0];
        let address = Address::from_slice(take(rest, 20, "address")?);
        let kind = match kind {
            1 => StateKind::Account,
            2 => StateKind::Storage(B256::from_slice(take(rest, 32, "slot")?)),
            other => return Err(format(format!("state entry {i}: kind {other}"))),
        };
        let len = u32::from_le_bytes(take(rest, 4, "proof_len")?.try_into().unwrap_or_default()) as usize;
        let proof = take(rest, len, "proof")?.to_vec();
        entries.push(StateEntry { anchor, address, kind, proof });
    }
    Ok(entries)
}

/// §4.9 over every entry, against the verified chain.
pub(super) fn verify_entries(
    entries: &[StateEntry],
    headers: &[(B256, N42Header)],
) -> Result<Vec<ProvenState>, LightClientError> {
    entries.iter().enumerate().map(|(i, entry)| verify_entry(i, entry, headers)).collect()
}

fn verify_entry(i: usize, entry: &StateEntry, headers: &[(B256, N42Header)]) -> Result<ProvenState, LightClientError> {
    let anchor = entry.anchor as usize;
    if anchor >= headers.len() {
        return Err(state(format!("entry {i}: anchor {anchor} is not below {} headers", headers.len())));
    }
    let header = &headers[anchor].1;
    let proof = QmdbProof::decode(&entry.proof).map_err(|e| state(format!("entry {i}: {e}")))?;
    let local = (proof.slot % TWIG_SIZE as u64) as usize;
    if proof.active_bits[local / 8] & (1 << (local % 8)) == 0 {
        return Err(state(format!("entry {i}: the proven leaf is not active")));
    }
    if !proof.verify_for_key(&header.state_root.0, &entry.key()) {
        return Err(state(format!("entry {i}: the proof does not verify for its key under header {anchor}'s state root")));
    }
    let (value, slot) = match entry.kind {
        StateKind::Account => (
            StateValue::Account(
                decode_gov5_account_value(&proof.value)
                    .ok_or_else(|| state(format!("entry {i}: not a MarshalV2 account")))?,
            ),
            None,
        ),
        StateKind::Storage(slot) => {
            let value: [u8; 32] = proof
                .value
                .as_slice()
                .try_into()
                .map_err(|_| state(format!("entry {i}: a slot value of {} bytes", proof.value.len())))?;
            (StateValue::Storage(B256::from(value)), Some(slot))
        }
    };
    Ok(ProvenState { anchor: entry.anchor, anchor_number: header.number, address: entry.address, slot, value, raw: proof.value })
}
