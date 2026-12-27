// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Calls into a set of RPC methods from inside the process.
//!
//! The modules that wrap reth's handlers (`deferred_logs`, `explorer_node`,
//! `reward_rpc`, `snapshot_gate`) answer from the handler underneath.
//! jsonrpsee offered this as `Methods::call` and `Methods::subscribe`; the
//! server-only copy reth carries since v2.12.0 keeps `raw_json_request` alone,
//! so the two are here, over it, with the same meaning.

use jsonrpsee::{
    types::{ErrorObjectOwned, Id, Request, Response, ResponsePayload},
    Methods,
};
use serde::de::DeserializeOwned;
use serde_json::value::{to_raw_value, RawValue};
use std::future::Future;
use tokio::sync::mpsc;

/// The parameters of a call, as the JSON text the handler reads.
pub trait ToRpcParams {
    /// The text, or `None` for a call without parameters.
    fn to_rpc_params(self) -> Result<Option<Box<RawValue>>, serde_json::Error>;
}

/// Why a call has no result.
#[derive(Debug, thiserror::Error)]
pub enum MethodsError {
    /// The request or the answer is not the JSON expected.
    #[error(transparent)]
    Parse(#[from] serde_json::Error),
    /// The handler's own error.
    #[error("{0}")]
    JsonRpc(ErrorObjectOwned),
}

/// A subscription made with [`InnerRpc::subscribe`]. Dropping it closes it.
#[derive(Debug)]
pub struct Subscription {
    rx: mpsc::Receiver<String>,
}

impl Subscription {
    /// The next item; `None` once the handler has ended the subscription.
    pub async fn next<T: DeserializeOwned>(&mut self) -> Option<Result<T, serde_json::Error>> {
        #[derive(serde::Deserialize)]
        struct Notification<T> {
            params: Item<T>,
        }
        #[derive(serde::Deserialize)]
        struct Item<T> {
            result: T,
        }
        let text = self.rx.recv().await?;
        Some(serde_json::from_str::<Notification<T>>(&text).map(|n| n.params.result))
    }
}

/// Calls and subscriptions on [`Methods`], in process.
pub trait InnerRpc {
    /// Calls `method` and reads its result as `T`.
    fn call<P, T>(&self, method: &str, params: P) -> impl Future<Output = Result<T, MethodsError>> + Send
    where
        P: ToRpcParams + Send,
        T: DeserializeOwned + Clone + Send;

    /// Subscribes with `method`; at most `buffer` items wait to be read.
    fn subscribe<P>(
        &self,
        method: &str,
        params: P,
        buffer: usize,
    ) -> impl Future<Output = Result<Subscription, MethodsError>> + Send
    where
        P: ToRpcParams + Send;
}

/// Sends the request and reads the result out of its response.
async fn request<T: DeserializeOwned + Clone>(
    methods: &Methods,
    method: &str,
    params: Option<Box<RawValue>>,
    buffer: usize,
) -> Result<(T, mpsc::Receiver<String>), MethodsError> {
    let request = serde_json::to_string(&Request::borrowed(method, params.as_deref(), Id::Number(0)))?;
    let (response, rx) = methods.raw_json_request(&request, buffer).await?;
    match serde_json::from_str::<Response<'_, T>>(&response)?.payload {
        ResponsePayload::Success(result) => Ok((result.into_owned(), rx)),
        ResponsePayload::Error(err) => Err(MethodsError::JsonRpc(err.into_owned())),
    }
}

impl InnerRpc for Methods {
    async fn call<P, T>(&self, method: &str, params: P) -> Result<T, MethodsError>
    where
        P: ToRpcParams + Send,
        T: DeserializeOwned + Clone + Send,
    {
        let params = params.to_rpc_params()?;
        request(self, method, params, 1).await.map(|(result, _)| result)
    }

    async fn subscribe<P>(&self, method: &str, params: P, buffer: usize) -> Result<Subscription, MethodsError>
    where
        P: ToRpcParams + Send,
    {
        let params = params.to_rpc_params()?;
        request::<Box<RawValue>>(self, method, params, buffer).await.map(|(_, rx)| Subscription { rx })
    }
}

/// Parameters by position, from a list or a pair of values.
macro_rules! by_position {
    ($(($($generics:tt)*) $ty:ty;)*) => {
        $(impl<$($generics)*> ToRpcParams for $ty {
            fn to_rpc_params(self) -> Result<Option<Box<RawValue>>, serde_json::Error> {
                to_raw_value(&self).map(Some)
            }
        })*
    };
}

/// An empty list is a call without parameters.
impl<P: serde::Serialize> ToRpcParams for Vec<P> {
    fn to_rpc_params(self) -> Result<Option<Box<RawValue>>, serde_json::Error> {
        if self.is_empty() { Ok(None) } else { to_raw_value(&self).map(Some) }
    }
}

by_position! {
    (P: serde::Serialize) [P; 1];
    (A: serde::Serialize, B: serde::Serialize) (A, B);
}
