// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! How an Engine API call gets to the execution layer.
//!
//! Separated from the Engine API client itself so the parts that are easy to get
//! wrong — method version selection, parameter shape, error mapping — can be
//! tested against a recorded transport rather than a live node. HTTP is then a
//! thin layer with almost no logic in it.
//!
//! It also means the client is not married to HTTP: an IPC socket or an
//! in-process handle can implement the same trait.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use alloy_rpc_types_engine::{Claims, JwtSecret};
use serde::Deserialize;
use serde_json::{json, Value};
use url::Url;

/// A JSON-RPC error returned by the execution layer.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct RpcError {
    /// The error code. Engine API defines its own range; see
    /// [`UNKNOWN_PAYLOAD`].
    pub code: i64,
    /// The message.
    pub message: String,
}

/// `engine_getPayload*` for a build the execution layer does not know about.
///
/// Distinct from a failure: the caller asked about a job that does not exist,
/// which is a normal outcome when a build was superseded or the EL restarted.
pub const UNKNOWN_PAYLOAD: i64 = -38001;

/// The method version does not match the fork the payload belongs to.
///
/// `engine_getPayloadV3` on a Prague build, for instance. Not a failure of the
/// build: the execution layer is saying "ask again with the right version".
pub const UNSUPPORTED_FORK: i64 = -38005;

/// The Engine API's "invalid payload attributes".
///
/// A version refusing a *field* rather than the method: Amsterdam requires
/// EIP-7843's slot number on a `forkchoiceUpdatedV4` that starts a build, and
/// every fork before it refuses one. A client without the fork schedule reads
/// this the same way it reads [`UNSUPPORTED_FORK`] — as "ask the next version
/// down".
pub const INVALID_PAYLOAD_ATTRIBUTES: i64 = -38003;

/// JSON-RPC's "method not found".
///
/// What a stock execution layer answers to this repo's `n42Engine` methods; the
/// client falls back to the Engine API's own shape and does not ask again.
pub const METHOD_NOT_FOUND: i64 = -32601;

impl std::fmt::Display for RpcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} (code {})", self.message, self.code)
    }
}

/// Why a call did not produce a result.
#[derive(Debug, thiserror::Error)]
pub enum TransportError {
    /// The execution layer answered with a JSON-RPC error.
    #[error("execution layer: {0}")]
    Rpc(RpcError),
    /// The call did not reach the execution layer, or its answer was unusable.
    #[error("transport: {0}")]
    Transport(String),
    /// The JWT could not be produced. Almost always a clock problem — the
    /// Engine API accepts an `iat` within 60 seconds of the server's clock, so
    /// a badly skewed machine fails every call with a 401.
    #[error("jwt: {0}")]
    Jwt(String),
}

/// A JSON-RPC channel to an execution layer.
#[async_trait::async_trait]
pub trait JsonRpcTransport: Send + Sync + 'static {
    /// Sends one call and returns its `result` field.
    async fn call(&self, method: &str, params: Vec<Value>) -> Result<Value, TransportError>;

    /// Sends the same method many times in one request, returning how many
    /// succeeded.
    ///
    /// The caller that needs this is a consensus loop forwarding a gossiped
    /// batch of transactions: one round trip each blocks that loop for the
    /// length of the batch, and nothing else — including the libp2p swarm —
    /// runs while it does. The default is the sequential version, so a
    /// transport with nothing better still works.
    async fn call_many(&self, method: &str, params_each: Vec<Vec<Value>>) -> usize {
        let mut ok = 0;
        for params in params_each {
            if self.call(method, params).await.is_ok() {
                ok += 1;
            }
        }
        ok
    }
}

/// The authenticated HTTP transport an Engine API endpoint expects.
#[derive(Debug)]
pub struct HttpTransport {
    client: reqwest::Client,
    url: Url,
    jwt: JwtSecret,
    next_id: AtomicU64,
    max_response_bytes: usize,
}

/// The largest response read from the execution layer: the Engine API's
/// largest payload as hex (twice the 256 MiB raw-payload cap) with room for
/// its JSON. A response is otherwise read whole into memory whatever it
/// claims (audit 2026-10 round 3, R3-P9).
pub const MAX_RESPONSE_BYTES: usize = 1 << 30;

/// Reads a response body, refusing one past `max` bytes as soon as it says
/// or shows so.
async fn read_capped(mut response: reqwest::Response, max: usize) -> Result<Vec<u8>, String> {
    if response.content_length().is_some_and(|len| len > max as u64) {
        return Err(format!("response of {} bytes exceeds {max}", response.content_length().unwrap_or_default()));
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|e| e.to_string())? {
        if body.len() + chunk.len() > max {
            return Err(format!("response exceeds {max} bytes"));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

impl HttpTransport {
    /// Connects to `url`, authenticating with `jwt`.
    ///
    /// `url` is the *auth* endpoint (reth's `--authrpc.port`, default 8551), not
    /// the public JSON-RPC port. Pointing this at the public port produces
    /// "method not found" for every Engine API call, which reads like a version
    /// problem and is not one.
    pub fn new(url: Url, jwt: JwtSecret, timeout: Duration) -> Result<Self, TransportError> {
        let client = reqwest::Client::builder()
            .timeout(timeout)
            .build()
            .map_err(|e| TransportError::Transport(e.to_string()))?;
        Ok(Self {
            client,
            url,
            jwt,
            next_id: AtomicU64::new(1),
            max_response_bytes: MAX_RESPONSE_BYTES,
        })
    }

    /// Caps the bytes one response may carry ([`MAX_RESPONSE_BYTES`] unless set).
    pub const fn with_max_response_bytes(mut self, max: usize) -> Self {
        self.max_response_bytes = max;
        self
    }

    /// Mints a bearer token for one call.
    ///
    /// Per call, not per connection: the Engine API rejects an `iat` more than
    /// 60 seconds from its own clock, so a cached token silently starts failing
    /// on a long-lived node.
    fn bearer(&self) -> Result<String, TransportError> {
        self.jwt
            .encode(&Claims::with_current_timestamp())
            .map(|token| format!("Bearer {token}"))
            .map_err(|e| TransportError::Jwt(e.to_string()))
    }
}

#[async_trait::async_trait]
impl JsonRpcTransport for HttpTransport {
    /// One HTTP request carrying a JSON-RPC array. Elements are independent —
    /// some accepted, some refused — so this counts the results rather than
    /// failing the batch, and a malformed answer counts as none accepted rather
    /// than as one failure.
    async fn call_many(&self, method: &str, params_each: Vec<Vec<Value>>) -> usize {
        if params_each.is_empty() {
            return 0;
        }
        let body: Vec<Value> = params_each
            .into_iter()
            .map(|params| {
                json!({
                    "jsonrpc": "2.0",
                    "id": self.next_id.fetch_add(1, Ordering::Relaxed),
                    "method": method,
                    "params": params,
                })
            })
            .collect();
        let Ok(bearer) = self.bearer() else { return 0 };
        let response = self
            .client
            .post(self.url.clone())
            .header(reqwest::header::AUTHORIZATION, bearer)
            .json(&body)
            .send()
            .await;
        let Ok(response) = response else { return 0 };
        let Ok(body) = read_capped(response, self.max_response_bytes).await else { return 0 };
        match serde_json::from_slice::<Value>(&body) {
            Ok(Value::Array(results)) => {
                results.iter().filter(|r| r.get("error").is_none()).count()
            }
            _ => 0,
        }
    }

    async fn call(&self, method: &str, params: Vec<Value>) -> Result<Value, TransportError> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let body = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        });

        // A send that fails before any response -- a pooled keep-alive
        // connection the server closed meanwhile, a reset -- is retried once
        // on a fresh connection; a timeout is not (the request may have been
        // acted on). Round 38: three such failures on a tenure leader's
        // forkchoiceUpdated each cost a view (10 s of timeout) and a window.
        let mut response = None;
        for attempt in 0..2u8 {
            match self
                .client
                .post(self.url.clone())
                .header(reqwest::header::AUTHORIZATION, self.bearer()?)
                .json(&body)
                .send()
                .await
            {
                Ok(r) => {
                    response = Some(r);
                    break;
                }
                Err(e) if attempt == 0 && !e.is_timeout() && (e.is_connect() || e.is_request()) => {
                    tracing::warn!(target: "n42.h2.el", method, %e, "engine request failed before a response; retrying once");
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                Err(e) => return Err(TransportError::Transport(e.to_string())),
            }
        }
        let response = response.expect("set on the successful attempt");

        // A 401 here is the JWT, not the payload, and saying so saves a long
        // detour through Engine API version differences.
        if response.status() == reqwest::StatusCode::UNAUTHORIZED {
            return Err(TransportError::Jwt(
                "execution layer rejected the token; check the jwt secret and the system clock"
                    .into(),
            ));
        }
        let status = response.status();
        let body = read_capped(response, self.max_response_bytes)
            .await
            .map_err(|e| TransportError::Transport(format!("HTTP {status}: {e}")))?;
        let body: Value = serde_json::from_slice(&body)
            .map_err(|e| TransportError::Transport(format!("HTTP {status}: {e}")))?;

        parse_response(body)
    }
}

/// Splits a JSON-RPC response into result or error.
///
/// Free-standing so it can be tested without a socket; malformed responses are
/// where a wrong port or a proxy in the way shows up.
pub fn parse_response(body: Value) -> Result<Value, TransportError> {
    if let Some(raw) = body.get("error") {
        let mut error: RpcError = serde_json::from_value(raw.clone())
            .map_err(|e| TransportError::Transport(format!("unparsable JSON-RPC error: {e}")))?;
        // The Engine API puts the cause of an internal error in `data.err`,
        // under a message that says "Server error" whatever happened.
        if let Some(cause) = raw.get("data").and_then(|data| data.get("err").unwrap_or(data).as_str())
            && !cause.is_empty()
            && !error.message.contains(cause)
        {
            error.message = format!("{}: {cause}", error.message);
        }
        return Err(TransportError::Rpc(error));
    }
    body.get("result").cloned().ok_or_else(|| {
        TransportError::Transport("JSON-RPC response has neither result nor error".into())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_result_comes_back_as_a_result() {
        let body = json!({"jsonrpc": "2.0", "id": 1, "result": {"status": "VALID"}});
        assert_eq!(parse_response(body).unwrap(), json!({"status": "VALID"}));
    }

    #[test]
    fn an_unknown_payload_keeps_its_code_so_the_caller_can_tell_it_apart() {
        let body = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "error": {"code": UNKNOWN_PAYLOAD, "message": "Unknown payload"},
        });
        match parse_response(body) {
            Err(TransportError::Rpc(err)) => assert_eq!(err.code, UNKNOWN_PAYLOAD),
            other => panic!("expected an RPC error, got {other:?}"),
        }
    }

    /// The cause an execution layer gives beside its message is part of the
    /// error's text; one that is the message already is not said twice.
    #[test]
    fn the_cause_in_an_errors_data_is_part_of_its_text() {
        let text = |error: Value| match parse_response(json!({"jsonrpc": "2.0", "id": 1, "error": error})) {
            Err(TransportError::Rpc(err)) => err.to_string(),
            other => panic!("expected an RPC error, got {other:?}"),
        };
        let cause = "block 303 asks for the hash of block 299";
        let said = format!("Server error: {cause} (code -32603)");
        assert_eq!(text(json!({"code": -32603, "message": "Server error", "data": {"err": cause}})), said);
        assert_eq!(text(json!({"code": -32603, "message": "Server error", "data": cause})), said);
        assert_eq!(text(json!({"code": -32603, "message": cause, "data": {"err": cause}})), format!("{cause} (code -32603)"));
        for data in [Value::Null, json!({"err": null}), json!({"at": 7}), json!(7), json!("")] {
            assert_eq!(text(json!({"code": 1, "message": "no", "data": data})), "no (code 1)");
        }
    }

    #[test]
    fn a_response_with_neither_field_is_an_error_not_a_null_result() {
        // What a wrong port or an HTTP proxy in the way tends to produce. Taking
        // it as a null result would turn a misconfiguration into a consensus
        // failure much later.
        let body = json!({"jsonrpc": "2.0", "id": 1});
        assert!(parse_response(body).is_err());
    }

    /// Audit 2026-10 round 3 (R3-P9): a response was read whole into memory
    /// whatever its size, here and on the `--el-rpc` path. One past the cap is
    /// refused, whether it declares its length or streams to the end.
    #[tokio::test]
    async fn a_response_past_its_cap_is_refused() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let result = format!("{{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":\"{}\"}}", "a".repeat(4096));
        for declared in [true, false] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url: Url = format!("http://{}", listener.local_addr().unwrap()).parse().unwrap();
            let body = result.clone();
            tokio::spawn(async move {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut request = vec![0u8; 8192];
                let _ = socket.read(&mut request).await;
                let head = if declared {
                    format!("HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n", body.len())
                } else {
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\nconnection: close\r\n\r\n".to_string()
                };
                let _ = socket.write_all(head.as_bytes()).await;
                let _ = socket.write_all(body.as_bytes()).await;
            });
            let transport = HttpTransport::new(url, JwtSecret::random(), Duration::from_secs(5))
                .unwrap()
                .with_max_response_bytes(1024);
            let err = transport.call("eth_test", vec![]).await.expect_err("past the cap");
            assert!(err.to_string().contains("exceeds"), "declared={declared}: {err}");
        }
    }

    #[test]
    fn a_null_result_is_a_result() {
        // `engine_forkchoiceUpdated` legitimately returns a null payload id, and
        // some clients spell an absent value this way.
        let body = json!({"jsonrpc": "2.0", "id": 1, "result": null});
        assert_eq!(parse_response(body).unwrap(), Value::Null);
    }
}
