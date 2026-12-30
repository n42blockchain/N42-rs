//! Bounded RPC input for `eth_simulateV1`.

use alloy_rpc_types_eth::simulate::{
    RawSimulatePayload, RawSimulatePayloadError, SimulatePayload, SimulatePayloadLimitExceeded,
};
use reth_rpc_eth_types::{
    simulate::{ethereum_answers, EthSimulateError},
    EthApiError,
};
use serde::{de::DeserializeOwned, Deserialize};

/// Maximum number of calls accepted in one `eth_simulateV1` request.
const MAX_SIMULATE_CALLS: usize = 4096;

/// Decodes an `eth_simulateV1` payload with at most `max_blocks` blocks and
/// [`MAX_SIMULATE_CALLS`] calls.
///
/// Too many blocks is [`EthSimulateError::TooManyBlocks`], any other error
/// [`EthApiError::InvalidParams`].
pub(crate) fn parse_simulate_payload<TxReq: DeserializeOwned>(
    payload: RawSimulatePayload<TxReq>,
    max_blocks: usize,
) -> Result<SimulatePayload<TxReq>, EthApiError> {
    let raw = match &payload {
        RawSimulatePayload::Raw(raw) if ethereum_answers() => Some(raw.clone()),
        _ => None,
    };
    let payload = payload.parse(max_blocks, MAX_SIMULATE_CALLS).map_err(|err| match err {
        RawSimulatePayloadError::LimitExceeded(SimulatePayloadLimitExceeded::Blocks) => {
            EthApiError::other(EthSimulateError::TooManyBlocks)
        }
        err => EthApiError::InvalidParams(err.to_string()),
    })?;
    if let Some(raw) = raw {
        refuse_unknown_block_override(raw.get())?;
    }
    Ok(payload)
}

/// N42: the names of `alloy_rpc_types_eth::BlockOverrides`, which passes over any other.
const BLOCK_OVERRIDES: [&str; 17] = [
    "number",
    "blockNumber",
    "difficulty",
    "time",
    "timestamp",
    "gasLimit",
    "coinbase",
    "feeRecipient",
    "random",
    "prevRandao",
    "baseFee",
    "baseFeePerGas",
    "blobBaseFee",
    "beaconRoot",
    "parentBeaconBlockRoot",
    "withdrawals",
    "blockHash",
];

/// N42: refuses a payload, decoded within its limits before, that names an unknown block override.
fn refuse_unknown_block_override(payload: &str) -> Result<(), EthApiError> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Payload {
        #[serde(default)]
        block_state_calls: Vec<Block>,
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Block {
        block_overrides: Option<serde_json::Map<String, serde_json::Value>>,
    }

    let payload: Payload =
        serde_json::from_str(payload).map_err(|err| EthApiError::InvalidParams(err.to_string()))?;
    let mut names = payload.block_state_calls.iter().flat_map(|b| &b.block_overrides).flatten();
    match names.find(|(name, _)| !BLOCK_OVERRIDES.contains(&name.as_str())) {
        Some((name, _)) => {
            Err(EthApiError::InvalidParams(format!("unknown field {name:?} in block override")))
        }
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_rpc_types_eth::TransactionRequest;
    use jsonrpsee_types::error::ErrorObjectOwned;

    fn payload_with_calls(counts: &[usize]) -> String {
        let blocks = counts
            .iter()
            .map(|&count| format!(r#"{{"calls":[{}]}}"#, vec!["{}"; count].join(",")))
            .collect::<Vec<_>>()
            .join(",");
        format!(r#"{{"blockStateCalls":[{blocks}]}}"#)
    }

    fn parse(
        input: &str,
        max_blocks: usize,
    ) -> Result<SimulatePayload<TransactionRequest>, EthApiError> {
        parse_simulate_payload(serde_json::from_str(input).unwrap(), max_blocks)
    }

    #[test]
    fn uses_configured_block_limit() {
        let input = payload_with_calls(&vec![0; 1025]);
        assert_eq!(parse(&input, 1025).unwrap().block_state_calls.len(), 1025);
        let err: ErrorObjectOwned = parse(&input, 1024).unwrap_err().into();
        assert_eq!(err.code(), -38026);
    }

    #[test]
    fn bounds_calls_across_blocks() {
        let input = payload_with_calls(&[MAX_SIMULATE_CALLS - 1, 2]);
        let err: ErrorObjectOwned = parse(&input, 2).unwrap_err().into();
        assert_eq!(err.code(), -32602);
    }

    #[test]
    fn accepts_call_limit() {
        let input = payload_with_calls(&[MAX_SIMULATE_CALLS]);
        assert_eq!(parse(&input, 1).unwrap().block_state_calls[0].calls.len(), MAX_SIMULATE_CALLS);
    }

    #[test]
    fn preserves_payload_fields() {
        let input = r#"{"blockStateCalls":[{"calls":[{}]}],"traceTransfers":true,"validation":true,"returnFullTransactions":true}"#;
        let expected = serde_json::from_str::<SimulatePayload<TransactionRequest>>(input).unwrap();
        let parsed = parse(input, 1).unwrap();
        assert_eq!(serde_json::to_value(parsed).unwrap(), serde_json::to_value(expected).unwrap());
    }
}
