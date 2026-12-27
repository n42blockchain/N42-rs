// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The JSON import road of a profile-1 member (chain 94's launcher runs no
//! raw channel: every import is `engine_newPayloadV5`), for the shared vector
//! tests: a block as the consensus layer holds it, through the consensus
//! layer's own call builder (`n42_h2_el_rpc::engine::new_payload_call`),
//! serialised, parsed back the way the Engine API parses its parameters, and
//! converted by this node's payload validator.

use alloy_eips::eip7685::{Requests, RequestsOrHash};
use alloy_primitives::{Bytes, B256};
use alloy_rpc_types_engine::{
    CancunPayloadFields, ExecutionData, ExecutionPayload, ExecutionPayloadSidecar, ExecutionPayloadV3,
    ExecutionPayloadV4, PraguePayloadFields,
};
use reth_payload_primitives::NewPayloadError;
use reth_primitives_traits::SealedBlock;
use serde_json::Value;

/// A block as a sealed gov5 header and its standard-typed transactions, as the
/// consensus layer reconstructs it from a gossiped body.
pub(crate) fn consensus_layer_payload(
    header: n42_header::N42Header,
    transactions: Vec<alloy_consensus::TxEnvelope>,
    withdrawals: Option<alloy_eips::eip4895::Withdrawals>,
) -> ExecutionData {
    let block = alloy_consensus::Block {
        header,
        body: alloy_consensus::BlockBody { transactions, ommers: Vec::new(), withdrawals },
    };
    n42_h2_consensus::execution_data_for_block(block.header.hash_slow(), &block)
}

/// `data` through the JSON road: the method the consensus layer picks and
/// the execution data the execution layer parses from its parameters.
pub(crate) fn through_json(data: &ExecutionData) -> (&'static str, ExecutionData) {
    let (method, params) = n42_h2_el_rpc::engine::new_payload_call(data).expect("a newPayload call");
    let wire: Vec<Value> = serde_json::from_str(&serde_json::to_string(&params).expect("serialises")).expect("parses");
    let cancun = CancunPayloadFields {
        versioned_hashes: serde_json::from_value::<Vec<B256>>(wire[1].clone()).expect("versioned hashes"),
        parent_beacon_block_root: serde_json::from_value::<B256>(wire[2].clone()).expect("beacon root"),
    };
    let requests = |value: &Value| PraguePayloadFields {
        requests: RequestsOrHash::Requests(Requests::new(
            serde_json::from_value::<Vec<Bytes>>(value.clone()).expect("a request list"),
        )),
    };
    let parsed = match method {
        "engine_newPayloadV5" => ExecutionData::new(
            ExecutionPayload::V4(serde_json::from_value::<ExecutionPayloadV4>(wire[0].clone()).expect("a V4 payload")),
            ExecutionPayloadSidecar::v4(cancun, requests(&wire[3])),
        ),
        "engine_newPayloadV4" => ExecutionData::new(
            ExecutionPayload::V3(serde_json::from_value::<ExecutionPayloadV3>(wire[0].clone()).expect("a V3 payload")),
            ExecutionPayloadSidecar::v4(cancun, requests(&wire[3])),
        ),
        other => panic!("a profile-1 block went to {other}"),
    };
    (method, parsed)
}

/// The execution layer's conversion of a JSON-road payload on `spec`, with
/// the validator the node builds for that chain.
pub(crate) fn convert_on(
    spec: std::sync::Arc<reth_chainspec::ChainSpec>,
    data: ExecutionData,
) -> Result<SealedBlock<n42_tx_types::Block>, NewPayloadError> {
    let validator = crate::engine_validator::N42EngineValidator::new(
        spec.clone(),
        crate::engine_validator::header_profile_for(spec.as_ref()),
    )
    .with_header_rules(crate::hotstuff_consensus::chain_header_rules(spec.as_ref()));
    <crate::engine_validator::N42EngineValidator<reth_chainspec::ChainSpec> as reth_engine_primitives::PayloadValidator<
        crate::engine_types::N42EngineTypes,
    >>::convert_payload_to_block(&validator, data)
    .map(std::sync::Arc::unwrap_or_clone)
}
