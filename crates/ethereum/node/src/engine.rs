//! Validates execution payload wrt Ethereum Execution Engine API version.

use alloy_rpc_types_engine::ExecutionData;
pub use alloy_rpc_types_engine::{
    ExecutionPayloadEnvelopeV2, ExecutionPayloadEnvelopeV3, ExecutionPayloadEnvelopeV4,
    ExecutionPayloadV1, PayloadAttributes as EthPayloadAttributes,
};
use reth_chainspec::{EthChainSpec, EthereumHardforks};
use reth_engine_primitives::{BlockAccessListDecodeError, EngineApiValidator, PayloadValidator};
use reth_ethereum_payload_builder::EthereumExecutionPayloadValidator;
use reth_ethereum_primitives::Block;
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
        self.inner.ensure_well_formed_payload(payload).map(Arc::new).map_err(Into::into)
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
}
