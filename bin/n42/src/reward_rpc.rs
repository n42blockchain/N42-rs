// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The block rewards in the answers of `eth_getBlockByNumber` and
//! `eth_getBlockByHash` on a native chain.
//!
//! A block's rewards are credited as withdrawals whose index is the reward's
//! place in the block. Explorers take a withdrawal's index as unique in the
//! whole chain, so the public transports show `2 * height + place`, as all
//! clients do. Only the answer differs: the block, its roots and what the
//! auth transport serves keep the place.

use alloy_eips::eip4895::Withdrawal;
use jsonrpsee::{
    core::{server::MethodsError, traits::ToRpcParams},
    types::ErrorObjectOwned,
    Methods, RpcModule,
};
use serde::Deserialize;
use serde_json::value::RawValue;
use std::borrow::Cow;

/// The methods whose answer is a block.
pub const METHODS: [&str; 2] = ["eth_getBlockByNumber", "eth_getBlockByHash"];

/// How many indexes a height has: a block has at most two rewards.
pub const PER_BLOCK: u64 = 2;

/// The parts of a block's answer read here; the rest is passed over.
#[derive(Deserialize)]
struct Shown<'a> {
    #[serde(borrow)]
    number: Option<Cow<'a, str>>,
    #[serde(borrow)]
    withdrawals: Option<&'a RawValue>,
}

/// `answer` with the indexes of its withdrawals counted over the chain;
/// `None` where there is nothing to change (no block, no withdrawal).
fn with_chain_indexes(answer: &str) -> Option<String> {
    let shown: Shown<'_> = serde_json::from_str(answer).ok()?;
    let height = u64::from_str_radix(shown.number?.strip_prefix("0x")?, 16).ok()?;
    let listed = shown.withdrawals?.get();
    let mut withdrawals: Vec<Withdrawal> = serde_json::from_str(listed).ok()?;
    if withdrawals.is_empty() {
        return None;
    }
    for (place, withdrawal) in (0..).zip(&mut withdrawals) {
        withdrawal.index = height.checked_mul(PER_BLOCK)?.checked_add(place)?;
    }
    // `listed` is a part of `answer`, borrowed from it.
    let from = (listed.as_ptr() as usize).checked_sub(answer.as_ptr() as usize)?;
    let (before, after) = (answer.get(..from)?, answer.get(from + listed.len()..)?);
    Some([before, &serde_json::to_string(&withdrawals).ok()?, after].concat())
}

/// The parameters as they came.
struct AsGiven(Option<Box<RawValue>>);

impl ToRpcParams for AsGiven {
    fn to_rpc_params(self) -> Result<Option<Box<RawValue>>, serde_json::Error> {
        Ok(self.0)
    }
}

async fn serve(method: &'static str, params: AsGiven, inner: &Methods) -> Result<Box<RawValue>, ErrorObjectOwned> {
    match inner.call::<_, Box<RawValue>>(method, params).await {
        Ok(answer) => Ok(with_chain_indexes(answer.get()).and_then(|text| RawValue::from_string(text).ok()).unwrap_or_else(|| {
            if answer.get().contains("\"withdrawals\":[{") {
                tracing::warn!(target: "reth::cli", method, "a block's rewards are shown with the indexes they have in the block");
            }
            answer
        })),
        Err(MethodsError::JsonRpc(err)) => Err(err),
        Err(err) => {
            Err(ErrorObjectOwned::owned(jsonrpsee::types::error::INTERNAL_ERROR_CODE, err.to_string(), None::<()>))
        }
    }
}

/// The [`METHODS`] that `inner` serves, each over `inner`'s handler.
pub fn wrapped_module(inner: &Methods) -> Result<RpcModule<()>, jsonrpsee::core::RegisterMethodError> {
    let mut module = RpcModule::new(());
    for name in METHODS {
        if inner.method(name).is_none() {
            continue;
        }
        let inner = inner.clone();
        module.register_async_method(name, move |params, _, _| {
            let inner = inner.clone();
            let given = params.as_str().map(|raw| RawValue::from_string(raw.to_owned())).transpose();
            async move {
                let given = given.map_err(|e| {
                    ErrorObjectOwned::owned(jsonrpsee::types::error::INVALID_PARAMS_CODE, e.to_string(), None::<()>)
                })?;
                serve(name, AsGiven(given), &inner).await
            }
        })?;
    }
    Ok(module)
}

/// Wraps the methods on the public transports. The auth transport is left
/// alone: the validator builds blocks from its answers.
pub fn install(modules: &mut reth_rpc_builder::TransportRpcModules) -> Result<(), jsonrpsee::core::RegisterMethodError> {
    let ours = |name: &str| METHODS.contains(&name);
    if let Some(inner) = modules.http_methods(ours) {
        modules.replace_http(wrapped_module(&inner)?)?;
    }
    if let Some(inner) = modules.ws_methods(ours) {
        modules.replace_ws(wrapped_module(&inner)?)?;
    }
    if let Some(inner) = modules.ipc_methods(ours) {
        modules.replace_ipc(wrapped_module(&inner)?)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    fn block(number: &str, withdrawals: Value) -> Value {
        json!({
            "hash": "0x01", "number": number, "withdrawalsRoot": "0x02",
            "transactions": [{"input": "0x", "withdrawals": "no list"}], "withdrawals": withdrawals, "size": "0x3",
        })
    }

    fn reward(index: &str, address: u8, amount: &str) -> Value {
        json!({"index": index, "validatorIndex": "0x0", "address": alloy_primitives::Address::repeat_byte(address), "amount": amount})
    }

    fn served() -> RpcModule<()> {
        let mut inner = RpcModule::new(());
        for name in METHODS {
            inner
                .register_method(name, |params, _, _| -> Result<Value, ErrorObjectOwned> {
                    let (asked, _full): (String, bool) = params.parse()?;
                    Ok(match asked.as_str() {
                        "0x0" => block("0x0", json!([])),
                        "0x5" | "0x6" => {
                            block(&asked, json!([reward("0x0", 1, "0x3b9aca00"), reward("0x1", 2, "0x7")]))
                        }
                        "0x7" => block("0x7", json!([reward("0x0", 1, "0x3b9aca00")])),
                        "old" => json!({"number": "0x1", "transactions": []}),
                        _ => Value::Null,
                    })
                })
                .unwrap();
        }
        wrapped_module(&inner).unwrap()
    }

    /// Two blocks in a row: four indexes, nothing else changed.
    #[tokio::test]
    async fn rewards_are_counted_over_the_chain() {
        let module = served();
        for name in METHODS {
            let five: Value = module.call(name, ("0x5", false)).await.unwrap();
            assert_eq!(five, block("0x5", json!([reward("0xa", 1, "0x3b9aca00"), reward("0xb", 2, "0x7")])));
            let six: Value = module.call(name, ("0x6", true)).await.unwrap();
            assert_eq!(six, block("0x6", json!([reward("0xc", 1, "0x3b9aca00"), reward("0xd", 2, "0x7")])));
            // The factor stays without a faucet.
            let seven: Value = module.call(name, ("0x7", false)).await.unwrap();
            assert_eq!(seven["withdrawals"][0]["index"], "0xe");
        }
    }

    #[tokio::test]
    async fn an_answer_without_rewards_is_as_before() {
        let module = served();
        let genesis: Value = module.call(METHODS[0], ("0x0", false)).await.unwrap();
        assert_eq!(genesis, block("0x0", json!([])));
        let old: Value = module.call(METHODS[0], ("old", false)).await.unwrap();
        assert_eq!(old, json!({"number": "0x1", "transactions": []}));
        let none: Value = module.call(METHODS[1], ("unknown", false)).await.unwrap();
        assert_eq!(none, Value::Null);
        // The inner handler's own error for parameters it refuses.
        let refused = module.call::<_, Value>(METHODS[0], [1]).await.unwrap_err();
        assert!(matches!(refused, MethodsError::JsonRpc(err) if err.code() == jsonrpsee::types::error::INVALID_PARAMS_CODE));
    }
}
