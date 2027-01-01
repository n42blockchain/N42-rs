//! Validates execution payload wrt Ethereum Execution Engine API version.

use alloy_eips::Decodable2718;
use alloy_primitives::Bytes;
use alloy_rlp::Header;
use alloy_rpc_types_engine::{ExecutionData, PayloadError};
pub use alloy_rpc_types_engine::{
    ExecutionPayloadEnvelopeV2, ExecutionPayloadEnvelopeV3, ExecutionPayloadEnvelopeV4,
    ExecutionPayloadV1, PayloadAttributes as EthPayloadAttributes,
};
use reth_chainspec::{EthChainSpec, EthereumHardforks};
use reth_engine_primitives::{BlockAccessListDecodeError, EngineApiValidator, PayloadValidator};
use reth_ethereum_payload_builder::EthereumExecutionPayloadValidator;
use reth_ethereum_primitives::{Block, TransactionSigned};
use reth_node_api::PayloadTypes;
use reth_payload_primitives::{
    validate_execution_requests, validate_version_specific_fields, EngineApiMessageVersion,
    EngineObjectValidationError, NewPayloadError, PayloadOrAttributes,
    VersionSpecificValidationError,
};
use reth_primitives_traits::SealedBlock;
use std::sync::Arc;

/// Validator for the ethereum engine API.
#[derive(Debug, Clone)]
pub struct EthereumEngineValidator<ChainSpec = reth_chainspec::ChainSpec> {
    inner: EthereumExecutionPayloadValidator<ChainSpec>,
}

impl<ChainSpec> EthereumEngineValidator<ChainSpec> {
    /// Instantiates a new validator.
    pub const fn new(chain_spec: Arc<ChainSpec>) -> Self {
        Self { inner: EthereumExecutionPayloadValidator::new(chain_spec) }
    }

    /// Returns the chain spec used by the validator.
    #[inline]
    fn chain_spec(&self) -> &ChainSpec {
        self.inner.chain_spec()
    }
}

/// Whether `tx` is a legacy transaction that does not decode for one reason alone: its gas price, a
/// number of up to 256 bits, needs more than the 128 the transaction type holds.
fn legacy_gas_price_overflows(mut tx: &[u8]) -> bool {
    let Ok(mut fields) = Header::decode_bytes(&mut tx, true) else { return false };
    let mut items = [[].as_slice(); 9];
    for item in &mut items {
        let Ok(bytes) = Header::decode_bytes(&mut fields, false) else { return false };
        *item = bytes;
    }
    if !tx.is_empty() || !fields.is_empty() || !(17..=32).contains(&items[1].len()) || items[1][0] == 0 {
        return false
    }
    // with a small gas price in its place the rest has to decode
    items[1] = &[1];
    let mut rest = Vec::new();
    alloy_rlp::encode_list::<_, [u8]>(&items, &mut rest);
    TransactionSigned::decode_2718_exact(&rest).is_ok()
}

impl<ChainSpec, Types> PayloadValidator<Types> for EthereumEngineValidator<ChainSpec>
where
    ChainSpec: EthChainSpec + EthereumHardforks + 'static,
    Types: PayloadTypes<ExecutionData = ExecutionData>,
{
    type Block = Block;

    fn convert_payload_to_block(
        &self,
        payload: ExecutionData,
    ) -> Result<Arc<SealedBlock<Self::Block>>, NewPayloadError> {
        // N42: the vendored payload type reads a zero-length access list as none, so the tree
        // would not decode it; in Amsterdam it is a list that does not decode.
        if payload.payload.as_v4().is_some_and(|v4| v4.block_access_list.is_empty()) &&
            self.chain_spec().is_amsterdam_active_at_timestamp(payload.payload.timestamp())
        {
            return Err(NewPayloadError::other(BlockAccessListDecodeError::new(
                alloy_rlp::Error::InputTooShort,
            )))
        }
        let transactions = payload.payload.transactions().clone();
        self.inner.ensure_well_formed_payload(payload).map(Arc::new).map_err(|error| {
            // N42: the envelope's decoding drops the reason of a legacy transaction.
            let undecoded = |tx: &&Bytes| TransactionSigned::decode_2718_exact(tx).is_err();
            if matches!(error, PayloadError::Decode(_)) &&
                transactions.iter().find(undecoded).is_some_and(|tx| legacy_gas_price_overflows(tx))
            {
                return PayloadError::Decode(alloy_rlp::Error::Overflow).into()
            }
            error.into()
        })
    }
}

impl<ChainSpec, Types> EngineApiValidator<Types> for EthereumEngineValidator<ChainSpec>
where
    ChainSpec: EthChainSpec + EthereumHardforks + 'static,
    Types: PayloadTypes<PayloadAttributes = EthPayloadAttributes, ExecutionData = ExecutionData>,
{
    fn validate_version_specific_fields(
        &self,
        version: EngineApiMessageVersion,
        payload_or_attrs: PayloadOrAttributes<'_, Types::ExecutionData, EthPayloadAttributes>,
    ) -> Result<(), EngineObjectValidationError> {
        payload_or_attrs
            .execution_requests()
            .map(|requests| validate_execution_requests(requests))
            .transpose()?;

        // N42: the vendored payload type reports a zero-length access list as absent. In an
        // Amsterdam payload it is a wrong list, not a missing one: the conversion
        // to a block then answers INVALID, as the Engine API asks, and not "invalid params".
        let zero_length_list = payload_or_attrs.slot_number().is_some() &&
            self.chain_spec().is_amsterdam_active_at_timestamp(payload_or_attrs.timestamp());
        match validate_version_specific_fields(self.chain_spec(), version, payload_or_attrs) {
            Err(EngineObjectValidationError::Payload(
                VersionSpecificValidationError::NoBlockAccessListPostAmsterdam,
            )) if zero_length_list => Ok(()),
            result => result,
        }
    }

    fn ensure_well_formed_attributes(
        &self,
        version: EngineApiMessageVersion,
        attributes: &EthPayloadAttributes,
    ) -> Result<(), EngineObjectValidationError> {
        validate_version_specific_fields(
            self.chain_spec(),
            version,
            PayloadOrAttributes::<Types::ExecutionData, EthPayloadAttributes>::PayloadAttributes(
                attributes,
            ),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_rpc_types_engine::{ExecutionPayload, ExecutionPayloadSidecar, ExecutionPayloadV4};
    use reth_chainspec::ChainSpecBuilder;
    use reth_ethereum_engine_primitives::EthEngineTypes;

    /// A zero-length access list in an Amsterdam payload does not decode, whatever the block
    /// hash; a list that decodes gets as far as the block hash.
    #[test]
    fn a_zero_length_access_list_does_not_decode() {
        let spec = Arc::new(ChainSpecBuilder::mainnet().amsterdam_activated().build());
        let validator = EthereumEngineValidator::new(spec);
        let convert = |list: &'static [u8]| {
            let mut v4 = ExecutionPayloadV4::from_block_slow(&Block::default());
            v4.block_access_list = list.into();
            let payload = ExecutionData::new(ExecutionPayload::V4(v4), ExecutionPayloadSidecar::none());
            PayloadValidator::<EthEngineTypes>::convert_payload_to_block(&validator, payload)
                .unwrap_err()
        };
        assert!(convert(&[]).to_string().starts_with("failed to decode block access list"));
        assert!(convert(&[0xc0]).is_block_hash_mismatch());
    }

    /// A legacy gas price over 128 bits is named as an overflow; a transaction with any other
    /// fault keeps its text, and one that decodes gets as far as the block hash.
    #[test]
    fn a_gas_price_over_128_bits_is_an_overflow() {
        let validator = EthereumEngineValidator::new(Arc::new(ChainSpecBuilder::mainnet().build()));
        let convert_all = |txs: [Vec<u8>; 2]| {
            let mut v1 = ExecutionPayloadV1::from_block_slow(&Block::default());
            v1.transactions = txs.map(Into::into).into();
            let payload = ExecutionData::new(v1.into(), ExecutionPayloadSidecar::none());
            PayloadValidator::<EthEngineTypes>::convert_payload_to_block(&validator, payload)
                .unwrap_err()
        };
        // nonce, gas price, gas limit, to, value, input, v, r, s
        let tx = |changes: &[(usize, &[u8])]| {
            let mut items = [&[1][..], &[7], &[0x52, 8], &[9; 20], &[1], &[], &[27], &[1], &[1]];
            changes.iter().for_each(|(at, item)| items[*at] = item);
            let mut out = Vec::new();
            alloy_rlp::encode_list::<_, [u8]>(&items, &mut out);
            out
        };
        let convert = |last| convert_all([tx(&[]), last]);
        let (most, high) = ([0xff; 16], [0xff; 31]);
        assert!(convert(tx(&[])).is_block_hash_mismatch());
        assert!(convert(tx(&[(1, &most)])).is_block_hash_mismatch());
        for price in [&[1; 17][..], &high, &[0xff; 32]] {
            assert_eq!(convert(tx(&[(1, price)])).to_string(), "overflow");
        }
        let behind = [tx(&[(1, &high)]), vec![0]].concat();
        let short = tx(&[(1, &high)])[..60].to_vec();
        for malformed in [
            tx(&[(1, &[0xff; 33])]),
            tx(&[(1, &[&[0][..], &high].concat())]),
            tx(&[(0, &[1; 9])]),
            tx(&[(1, &high), (0, &[1; 9])]),
            tx(&[(1, &high), (3, &[9; 19])]),
            behind,
            short,
        ] {
            assert_eq!(convert(malformed.clone()).to_string(), "Unexpected type flag");
            // the first transaction that does not decode gives the reason
            let both = convert_all([malformed, tx(&[(1, &high)])]);
            assert_eq!(both.to_string(), "Unexpected type flag");
        }
    }
}
