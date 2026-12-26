// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The RPC of an explorer node (`n42_qmdb_reth::explorer_node`): `debug` for
//! reading only, and an Engine API that builds nothing.

use jsonrpsee::{
    core::{server::MethodsError, traits::ToRpcParams, RegisterMethodError},
    types::ErrorObjectOwned,
    Methods, RpcModule,
};
use n42_qmdb_reth::explorer_node::{FLAG, ROLE, ROLE_METHOD};
use serde_json::{value::RawValue, Value};

use crate::native_rpc::UNSUPPORTED_CODE;

/// The `debug` methods an explorer node serves: they read a block or run it
/// again. Every other one is refused, `debug_setHead` with them.
pub const DEBUG_METHODS: [&str; 14] = [
    "debug_getRawHeader",
    "debug_getRawBlock",
    "debug_getRawBlockAccessList",
    "debug_getRawTransaction",
    "debug_getRawTransactions",
    "debug_getRawReceipts",
    "debug_getBadBlocks",
    "debug_traceBlock",
    "debug_traceBlockByHash",
    "debug_traceBlockByNumber",
    "debug_traceTransaction",
    "debug_traceCall",
    "debug_traceCallMany",
    "debug_chainConfig",
];

fn refused_debug(name: &str) -> bool {
    name.starts_with("debug_") && !DEBUG_METHODS.contains(&name)
}

/// The auth transport's methods that build a block, hand one out or propose.
fn refused_auth(name: &str) -> bool {
    name.starts_with("engine_getPayloadV")
        || name.starts_with("consensusExt_")
        || name.starts_with("testing_")
        || matches!(name, "n42Engine_getPayloadRaw" | "n42Engine_startBuild" | "n42Engine_payloadEndpoint")
}

fn refusal(name: &str) -> ErrorObjectOwned {
    ErrorObjectOwned::owned(UNSUPPORTED_CODE, format!("{name} is refused on an explorer node ({FLAG})"), None::<()>)
}

/// Refusals of the methods of `inner` that `which` names.
fn refusals(inner: &Methods, which: fn(&str) -> bool) -> Result<RpcModule<()>, RegisterMethodError> {
    let mut module = RpcModule::new(());
    for name in inner.method_names().filter(|name| which(name)) {
        module.register_method(name, move |_, _, _| -> Result<(), ErrorObjectOwned> { Err(refusal(name)) })?;
    }
    Ok(module)
}

struct AsGiven(Option<Box<RawValue>>);

impl ToRpcParams for AsGiven {
    fn to_rpc_params(self) -> Result<Option<Box<RawValue>>, serde_json::Error> {
        Ok(self.0)
    }
}

/// Whether a forkchoice's parameters ask for a build: a second one that is
/// not `null`, or parameters by name.
fn asks_for_a_build(params: Option<&str>) -> bool {
    match params.map(serde_json::from_str::<Value>) {
        None => false,
        Some(Ok(Value::Array(list))) => list.iter().skip(1).any(|value| !value.is_null()),
        Some(_) => true,
    }
}

/// The auth transport's methods as an explorer node answers them.
pub fn auth_module(inner: &Methods) -> Result<RpcModule<()>, RegisterMethodError> {
    let mut module = refusals(inner, refused_auth)?;
    for name in inner.method_names().filter(|name| name.starts_with("engine_forkchoiceUpdatedV")) {
        let inner = inner.clone();
        module.register_async_method(name, move |params, _, _| {
            let inner = inner.clone();
            let build = asks_for_a_build(params.as_str());
            let given = params.as_str().and_then(|raw| RawValue::from_string(raw.to_owned()).ok());
            async move {
                if build {
                    return Err(refusal("a forkchoice with payload attributes"));
                }
                match inner.call::<_, Box<RawValue>>(name, AsGiven(given)).await {
                    Ok(answer) => Ok(answer),
                    Err(MethodsError::JsonRpc(err)) => Err(err),
                    Err(err) => Err(ErrorObjectOwned::owned(
                        jsonrpsee::types::error::INTERNAL_ERROR_CODE,
                        err.to_string(),
                        None::<()>,
                    )),
                }
            }
        })?;
    }
    Ok(module)
}

/// Makes the node's RPC an explorer node's. Installed after every module.
pub fn install(
    modules: &mut reth_rpc_builder::TransportRpcModules,
    auth: &mut reth_rpc_builder::auth::AuthRpcModule,
) -> Result<(), RegisterMethodError> {
    if let Some(inner) = modules.http_methods(refused_debug) {
        modules.replace_http(refusals(&inner, refused_debug)?)?;
    }
    if let Some(inner) = modules.ws_methods(refused_debug) {
        modules.replace_ws(refusals(&inner, refused_debug)?)?;
    }
    if let Some(inner) = modules.ipc_methods(refused_debug) {
        modules.replace_ipc(refusals(&inner, refused_debug)?)?;
    }
    let inner: Methods = auth.module_mut().clone().into();
    auth.replace_auth_methods(auth_module(&inner)?)?;
    let mut role = RpcModule::new(());
    role.register_method(ROLE_METHOD, |_, _, _| ROLE)?;
    auth.merge_auth_methods(role)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn inner(names: &[&'static str]) -> Methods {
        let mut module = RpcModule::new(());
        for name in names {
            module.register_method(name, |_, _, _| "served").unwrap();
        }
        module.into()
    }

    async fn refused(module: &RpcModule<()>, name: &str, params: Value) -> bool {
        let params = params.as_array().unwrap().clone();
        match module.call::<_, Value>(name, params).await {
            Err(MethodsError::JsonRpc(err)) => {
                assert_eq!(err.code(), UNSUPPORTED_CODE);
                true
            }
            other => {
                assert_eq!(other.unwrap(), "served", "{name}");
                false
            }
        }
    }

    #[tokio::test]
    async fn an_explorer_node_builds_nothing() {
        use serde_json::json;
        let all = inner(&[
            "engine_forkchoiceUpdatedV3", "engine_forkchoiceUpdatedV4", "engine_getPayloadV4", "engine_getPayloadBodiesByHashV1",
            "engine_newPayloadV4", "n42Engine_getPayloadRaw", "n42Engine_startBuild", "n42Engine_payloadEndpoint",
            "n42Engine_persistedBlock", "consensusExt_propose",
        ]);
        let module = auth_module(&all).unwrap();
        for name in ["engine_forkchoiceUpdatedV3", "engine_forkchoiceUpdatedV4"] {
            assert!(!refused(&module, name, json!([{}])).await);
            assert!(!refused(&module, name, json!([{}, null])).await);
            assert!(refused(&module, name, json!([{}, {"timestamp": "0x1"}])).await);
            assert!(refused(&module, name, json!([{}, null, {}])).await);
        }
        for name in
            ["engine_getPayloadV4", "n42Engine_getPayloadRaw", "n42Engine_startBuild", "n42Engine_payloadEndpoint", "consensusExt_propose"]
        {
            assert!(refused(&module, name, json!([])).await, "{name}");
        }
        // Not replaced: served as before.
        for name in ["engine_newPayloadV4", "engine_getPayloadBodiesByHashV1", "n42Engine_persistedBlock"] {
            assert!(module.method(name).is_none(), "{name}");
        }
        assert!(!asks_for_a_build(None) && asks_for_a_build(Some(r#"{"payloadAttributes":{}}"#)));
    }

    #[tokio::test]
    async fn debug_reads_only() {
        use serde_json::json;
        let all = inner(&[
            "debug_setHead", "debug_clearTxpool", "debug_chaindbCompact", "debug_dbGet", "debug_traceTransaction", "eth_call", "trace_block",
        ]);
        let module = refusals(&all, refused_debug).unwrap();
        for name in ["debug_setHead", "debug_clearTxpool", "debug_chaindbCompact", "debug_dbGet"] {
            assert!(refused(&module, name, json!([])).await, "{name}");
        }
        assert_eq!(module.method_names().count(), 4);
    }
}
