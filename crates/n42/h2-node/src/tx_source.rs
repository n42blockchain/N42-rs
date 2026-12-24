// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The transactions this node's own pool admits, read from its public
//! JSON-RPC so they can be gossiped to the fleet.
//!
//! The Engine API's auth endpoint takes transactions but cannot list them,
//! so this polls the public endpoint every half second: a fresh
//! `eth_newPendingTransactionFilter`, one `eth_getFilterChanges` on the
//! previous one, `eth_uninstallFilter` for it, and `eth_getRawTransactionByHash`
//! for each new hash.
//!
//! One filter per poll, not one for the life of the task, because reth answers
//! `eth_getFilterChanges` with nothing -- for a pending-transaction filter too --
//! until a block has arrived since that filter's last poll
//! (`filter.block > best_number` in its `EthFilter::filter_changes`); a filter
//! it has just installed is always answered. A long-lived filter therefore
//! handed over this pool's transactions once per block, just after the block
//! committed, and the member that led the next view never had them in time
//! (profile-1 mixed round gate3d: the member following a Rust member sealed
//! 3-8 of the 120 transactions submitted at that member).

use alloy_primitives::{map::B256HashSet, Bytes, B256};
use n42_h2_el_rpc::{transport::METHOD_NOT_FOUND, JsonRpcTransport, TransportError};
use serde_json::{json, Value};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;
use tracing::{debug, info};

const POLL: Duration = Duration::from_millis(500);

/// How many transactions go in one JSON-RPC batch.
///
/// A batch is one HTTP body and the execution layer caps how large that may
/// be (reth's `--rpc.max-request-size`, 15 MB by default). A hex-encoded
/// transfer is a few hundred bytes of JSON, so a thousand is comfortably
/// inside any such limit while still being a thousand round trips saved.
const FORWARD_CHUNK: usize = 1000;

/// Hands the fleet's gossiped transactions to this node's pool, off the
/// consensus loop.
///
/// Its own task for one reason, and it is the largest single result in this
/// fleet's history. Done inline, this is the only work in the service loop
/// whose size is set by the *fleet's* send rate rather than by the chain's:
/// the loop cannot poll its transport while it awaits, so a step that hands
/// over everything that arrived is a step during which the node is deaf to
/// proposals, votes and bodies. At 6,000 senders that was measured as one
/// member receiving nothing at all for 11.1 s, the view it should have led
/// expiring 31 ms before the body it was waiting for arrived, and every view
/// that member led costing the whole fleet a six-second timeout for the rest
/// of the round. Moving it here took the fleet from 13,714 TPS to 38,786 and
/// the block cycle from 1.667 s to 0.588 s.
///
/// Rationing it inline is not a substitute and was measured not to be: a
/// bounded batch every step is the same total work, spent in smaller pieces,
/// and it left the fleet at 12,190 TPS. The loop must not wait for the pool
/// at all.
///
/// `refused` gets the hashes the pool refused, read from the batch's reply
/// (see [`refused_in_reply`]); the service takes them back out of its "heard
/// from the fleet" set so a later local resubmission is gossiped.
pub async fn forward_transactions(
    rpc_url: url::Url,
    mut source: mpsc::Receiver<Vec<Bytes>>,
    refused: Option<mpsc::Sender<Vec<B256>>>,
) {
    let client = match reqwest::Client::builder().timeout(Duration::from_secs(5)).build() {
        Ok(client) => client,
        Err(err) => {
            debug!(target: "n42.h2.node", %err, "transaction forwarding: no HTTP client");
            return;
        }
    };
    while let Some(batch) = source.recv().await {
        for chunk in batch.chunks(FORWARD_CHUNK) {
            post_raw_transactions(&client, &rpc_url, chunk, refused.as_ref()).await;
        }
    }
}

/// Posts one batch of `eth_sendRawTransaction` calls to the public RPC.
async fn post_raw_transactions(
    client: &reqwest::Client,
    rpc_url: &url::Url,
    chunk: &[Bytes],
    refused: Option<&mpsc::Sender<Vec<B256>>>,
) {
    let body: Vec<Value> = chunk
        .iter()
        .enumerate()
        .map(|(id, raw)| json!({"jsonrpc": "2.0", "id": id, "method": "eth_sendRawTransaction", "params": [raw]}))
        .collect();
    // Every rejection here is expected traffic -- a transaction the
    // pool already holds, one whose nonce has been mined, or a pool
    // that is simply full -- and nothing is retried. The reply is read
    // once, for one reason: a refused transaction must not stay marked
    // as "heard from the fleet", or the pool admitting it later from a
    // local submission would never gossip it.
    let reply = match client.post(rpc_url.clone()).json(&body).send().await {
        Ok(response) => response.bytes().await,
        Err(err) => {
            debug!(target: "n42.h2.node", %err, count = chunk.len(), "could not hand transactions to the pool");
            return;
        }
    };
    if let (Some(refused), Ok(reply)) = (refused, reply) {
        note_refused(refused, refused_in_reply(&reply, chunk));
    }
}

/// The execution layer's method for gossiped transactions
/// (`bin/n42/src/engine_ext.rs`), on its authenticated port.
pub const ADD_GOSSIPED_METHOD: &str = "n42Engine_addGossipedTransactions";

/// How long after a "method not found" [`ADD_GOSSIPED_METHOD`] is asked for
/// again: the execution layer may have been upgraded meanwhile.
const ASK_AGAIN: Duration = Duration::from_secs(60);

/// The most transaction bytes in one [`ADD_GOSSIPED_METHOD`] call; as hex they
/// are twice that, well inside the authenticated port's 128 MiB per request.
const GOSSIP_CALL_BYTES: usize = 16 << 20;

/// Hands the fleet's gossiped transactions to this node's pool as what they
/// are, over `door`, the execution layer's authenticated transport, so that
/// the pool takes them as external and a user's `eth_sendRawTransaction` as
/// local. Otherwise [`forward_transactions`], its own task included.
///
/// An execution layer that answers "method not found" (an older one, or a
/// chain it does not offer the method on) gets them by
/// `eth_sendRawTransaction` at `rpc_url`, and is asked again every
/// [`ASK_AGAIN`]. Only that answer does this: after a timeout or a failed
/// connection the batch is dropped, as [`forward_transactions`] drops one.
pub async fn forward_gossiped_transactions<T: JsonRpcTransport>(
    door: T,
    rpc_url: url::Url,
    source: mpsc::Receiver<Vec<Bytes>>,
    refused: Option<mpsc::Sender<Vec<B256>>>,
) {
    forward_gossiped_asking_again(door, rpc_url, source, refused, ASK_AGAIN).await;
}

async fn forward_gossiped_asking_again<T: JsonRpcTransport>(
    door: T,
    rpc_url: url::Url,
    mut source: mpsc::Receiver<Vec<Bytes>>,
    refused: Option<mpsc::Sender<Vec<B256>>>,
    ask_again: Duration,
) {
    let client = match reqwest::Client::builder().timeout(Duration::from_secs(5)).build() {
        Ok(client) => client,
        Err(err) => {
            debug!(target: "n42.h2.node", %err, "transaction forwarding: no HTTP client");
            return;
        }
    };
    // When the method was last found missing; `None` while it is served.
    let mut missing_since: Option<std::time::Instant> = None;
    while let Some(batch) = source.recv().await {
        for chunk in call_chunks(&batch) {
            if missing_since.is_none_or(|since| since.elapsed() >= ask_again) {
                match door.call(ADD_GOSSIPED_METHOD, vec![json!(chunk)]).await {
                    Ok(answer) => {
                        if missing_since.take().is_some() {
                            info!(target: "n42.h2.node", "the execution layer now has {ADD_GOSSIPED_METHOD}");
                        }
                        if let Some(refused) = &refused {
                            note_refused(refused, refused_in_answer(&answer, chunk));
                        }
                        continue;
                    }
                    Err(TransportError::Rpc(err)) if err.code == METHOD_NOT_FOUND => {
                        if missing_since.is_none() {
                            info!(target: "n42.h2.node", "the execution layer has no {ADD_GOSSIPED_METHOD}; gossiped transactions go to eth_sendRawTransaction");
                        }
                        missing_since = Some(std::time::Instant::now());
                    }
                    Err(err) => {
                        debug!(target: "n42.h2.node", %err, count = chunk.len(), "could not hand transactions to the pool");
                        continue;
                    }
                }
            }
            post_raw_transactions(&client, &rpc_url, chunk, refused.as_ref()).await;
        }
    }
}

/// `batch` in order, in pieces of at most [`FORWARD_CHUNK`] transactions and
/// [`GOSSIP_CALL_BYTES`] bytes (one larger transaction is a piece of its own).
fn call_chunks(batch: &[Bytes]) -> impl Iterator<Item = &[Bytes]> {
    let mut rest = batch;
    std::iter::from_fn(move || {
        let mut bytes = 0usize;
        let fits = rest
            .iter()
            .take(FORWARD_CHUNK)
            .take_while(|raw| {
                bytes = bytes.saturating_add(raw.len());
                bytes <= GOSSIP_CALL_BYTES
            })
            .count();
        let (chunk, after) = rest.split_at(fits.max(1).min(rest.len()));
        rest = after;
        (!chunk.is_empty()).then_some(chunk)
    })
}

/// The hashes of the transactions of `chunk` that an [`ADD_GOSSIPED_METHOD`]
/// answer says the pool refused: one element per transaction, `null` for one
/// it took, the error's text otherwise. The two errors that are no refusals
/// are [`refused_in_reply`]'s, and an answer that does not fit the chunk says
/// nothing, as there.
fn refused_in_answer(answer: &Value, chunk: &[Bytes]) -> Vec<B256> {
    match answer.as_array() {
        Some(verdicts) if verdicts.len() == chunk.len() => verdicts
            .iter()
            .zip(chunk)
            .filter(|(verdict, _)| verdict.as_str().is_some_and(|message| !pool_has_it(message)))
            .map(|(_, raw)| alloy_primitives::keccak256(raw))
            .collect(),
        _ => Vec::new(),
    }
}

/// The hashes of the transactions of `chunk` that a JSON-RPC batch reply to
/// its `eth_sendRawTransaction` calls says the pool refused.
///
/// An element with an `error` is a refusal, matched to the transaction by its
/// `id` (the index in `chunk`); an element with a `result` was admitted. Two
/// errors are not refusals, because the transaction is in the pool or the
/// chain already: "already known" and "nonce too low" (reth answers both with
/// -32000, so the message decides; the binary ingest counts the same two as
/// accepted). Counting "already known" as a refusal would unmark a
/// transaction this pool admitted from a local submission when the fleet's
/// copy of it arrived before the pending filter reported it, and the pool's
/// echo would then be gossiped back. A reply that is one error object
/// instead of an array refused the whole batch, unless its error is one of
/// those two. A reply that cannot be read says nothing, and nothing is
/// returned: the hashes stay marked, which is the behaviour before replies
/// were read.
///
/// One parse of the body, straight into the array or the object (chosen by
/// its first byte, no intermediate buffering), with the results skipped
/// unread and the messages borrowed where they need no unescaping; a
/// transaction is hashed only when it was refused.
pub(crate) fn refused_in_reply(reply: &[u8], chunk: &[Bytes]) -> Vec<B256> {
    #[derive(serde::Deserialize)]
    struct Error<'a> {
        #[serde(default, borrow)]
        message: std::borrow::Cow<'a, str>,
    }
    #[derive(serde::Deserialize)]
    struct Element<'a> {
        #[serde(default)]
        id: Option<usize>,
        #[serde(default, borrow)]
        error: Option<Error<'a>>,
    }
    impl Element<'_> {
        fn refused(&self) -> bool {
            self.error.as_ref().is_some_and(|error| !pool_has_it(&error.message))
        }
    }
    match reply.iter().find(|byte| !byte.is_ascii_whitespace()) {
        Some(b'[') => match serde_json::from_slice::<Vec<Element<'_>>>(reply) {
            Ok(elements) => elements
                .iter()
                .filter(|element| element.refused())
                .filter_map(|element| element.id.and_then(|id| chunk.get(id)))
                .map(alloy_primitives::keccak256)
                .collect(),
            Err(_) => Vec::new(),
        },
        Some(b'{') => match serde_json::from_slice::<Element<'_>>(reply) {
            Ok(element) if element.refused() => chunk.iter().map(alloy_primitives::keccak256).collect(),
            _ => Vec::new(),
        },
        _ => Vec::new(),
    }
}

/// Whether an `eth_sendRawTransaction` error says the transaction is already
/// in the pool ("already known") or already mined ("nonce too low"), in
/// reth's and geth's wording.
fn pool_has_it(message: &str) -> bool {
    let message = message.trim_start().as_bytes();
    [b"already known".as_slice(), b"nonce too low".as_slice()]
        .iter()
        .any(|prefix| message.len() >= prefix.len() && message[..prefix.len()].eq_ignore_ascii_case(prefix))
}

/// Hands refused hashes to the service without waiting: the channel is read
/// every loop step, and a full one loses only the unmarking (the hashes stay
/// marked, as they were before refusals were reported).
fn note_refused(refused: &mpsc::Sender<Vec<B256>>, hashes: Vec<B256>) {
    if hashes.is_empty() {
        return;
    }
    let count = hashes.len();
    if refused.try_send(hashes).is_err() {
        debug!(target: "n42.h2.node", count, "refused-transaction report dropped: the service is behind");
    }
}

/// Feeds every transaction the pool admits into `sink`, in batches, until
/// the receiver is dropped.
pub async fn poll_pending_transactions(rpc_url: url::Url, sink: mpsc::Sender<Vec<Bytes>>) {
    let client = match reqwest::Client::builder().timeout(Duration::from_secs(5)).build() {
        Ok(client) => client,
        Err(err) => {
            debug!(target: "n42.h2.node", %err, "transaction source: no HTTP client");
            return;
        }
    };
    let call = |method: &'static str, params: Vec<Value>| {
        let client = client.clone();
        let url = rpc_url.clone();
        async move {
            let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
            let response: Value = client.post(url).json(&body).send().await.ok()?.json().await.ok()?;
            response.get("result").cloned()
        }
    };
    // The filter this poll reads, installed by the previous poll.
    let mut filter: Option<Value> = None;
    // What the previous poll handed over: a transaction admitted between
    // installing the next filter and reading the current one is in both.
    let mut previous = B256HashSet::default();
    loop {
        tokio::time::sleep(POLL).await;
        if sink.is_closed() {
            return;
        }
        // Installed before the current one is read, so nothing admitted in
        // between is missed; see the module documentation for why a filter
        // is read only once.
        let next = call("eth_newPendingTransactionFilter", vec![]).await.filter(|id| !id.is_null());
        let Some(current) = filter.take() else {
            filter = next;
            continue;
        };
        let changes = call("eth_getFilterChanges", vec![current.clone()]).await.filter(|changes| !changes.is_null());
        if next.is_some() {
            // Read once; reth would answer it again only after a block.
            let _ = call("eth_uninstallFilter", vec![current]).await;
            filter = next;
        } else if changes.is_some() {
            // The node took no new filter: keep reading this one, which still
            // answers once a block.
            filter = Some(current);
        }
        let Some(changes) = changes else {
            // The node forgot the filter (a restart), or is gone; a new one is
            // made on the next poll.
            continue;
        };
        let hashes: Vec<B256> = serde_json::from_value(changes).unwrap_or_default();
        let hashes: Vec<B256> = hashes.into_iter().filter(|hash| !previous.contains(hash)).collect();
        previous = hashes.iter().copied().collect();
        let mut batch = Vec::with_capacity(hashes.len());
        for hash in hashes {
            if let Some(raw) = call("eth_getRawTransactionByHash", vec![json!(hash)]).await
                && let Ok(raw) = serde_json::from_value::<Bytes>(raw)
                && !raw.is_empty()
            {
                batch.push(raw);
            }
        }
        if !batch.is_empty() && sink.send(batch).await.is_err() {
            return;
        }
    }
}

/// Transactions per frame on the binary ingest. Its server takes up to 10,000;
/// a frame is also the unit one connection waits on, so smaller frames spread
/// a burst over the connections instead of queueing it behind one.
const INGEST_FRAME: usize = 1000;

/// Hands gossiped transactions to the execution layer over its binary ingest
/// (`N42_TX_INGEST`, the same socket the load generator uses) instead of
/// JSON-RPC.
///
/// The JSON path in [`forward_transactions`] tops out in the tens of
/// thousands a second: each transaction is hex in a JSON array that the RPC
/// server parses, decodes and recovers one at a time on its request path.
/// That was enough while a leader built one block in seven, because its pool
/// had seven cycles to refill from its own share of the load. A leader with a
/// tenure builds every block, so its pool has to refill at the chain's whole
/// rate -- 163,000 a second at the bench tier -- and six sevenths of that
/// arrives here, by gossip. The ingest server recovers senders on blocking
/// threads in parallel and admits a frame at a time, and it applies the
/// pool's high-water gate by delaying its reply, which is the backpressure
/// this task wants: a full pool stalls the forwarder, the loop's queue fills,
/// and the loop drops the excess gossip as it already does.
///
/// `connections` streams share the work round-robin; each waits for the reply
/// to its frame before sending the next, so the parallelism is the number of
/// connections. Connecting is lazy and retried per frame, because the
/// execution layer is usually still starting when the validator does.
pub async fn forward_transactions_over_ingest(
    addr: String,
    mut source: mpsc::Receiver<Vec<Bytes>>,
    connections: usize,
    refused: Option<mpsc::Sender<Vec<B256>>>,
) {
    let connections = connections.max(1);
    let mut lanes: Vec<mpsc::Sender<Vec<Bytes>>> = Vec::with_capacity(connections);
    for lane in 0..connections {
        let (tx, rx) = mpsc::channel::<Vec<Bytes>>(4);
        tokio::spawn(ingest_lane(addr.clone(), lane, rx, refused.clone()));
        lanes.push(tx);
    }
    let mut next = 0usize;
    while let Some(batch) = source.recv().await {
        for frame in batch.chunks(INGEST_FRAME) {
            let lane = &lanes[next % lanes.len()];
            next = next.wrapping_add(1);
            // Waits here, not `try_send`: the loop already bounded what it
            // hands over, and a lane that is behind is the ingest telling us
            // the pool is full. Dropping here would drop what the gate meant
            // to delay.
            if lane.send(frame.to_vec()).await.is_err() {
                return;
            }
        }
    }
}

/// One connection's worth of [`forward_transactions_over_ingest`].
///
/// The ingest answers a frame with a count, not a verdict per transaction,
/// so only a frame it refused entirely (`accepted == 0`) is reported to
/// `refused`. Its count includes what the pool already held and what the
/// chain already mined, so a zero means none of the frame is in the pool. A
/// frame refused in part is not reported (which ones is not known), nor is
/// any frame under `N42_TX_INGEST_ASYNC=1`, which answers with the frame's
/// size before admitting it.
async fn ingest_lane(
    addr: String,
    lane: usize,
    mut frames: mpsc::Receiver<Vec<Bytes>>,
    refused: Option<mpsc::Sender<Vec<B256>>>,
) {
    let mut stream: Option<tokio::net::TcpStream> = None;
    let mut forwarded: u64 = 0;
    let mut accepted_total: u64 = 0;
    let mut last_report = std::time::Instant::now();
    while let Some(frame) = frames.recv().await {
        if stream.is_none() {
            match tokio::net::TcpStream::connect(&addr).await {
                Ok(s) => {
                    let _ = s.set_nodelay(true);
                    stream = Some(s);
                }
                Err(err) => {
                    debug!(target: "n42.h2.node", %err, %addr, lane, count = frame.len(), "ingest not reachable; transactions dropped");
                    continue;
                }
            }
        }
        let mut wire = Vec::with_capacity(4 + frame.iter().map(|raw| 4 + raw.len()).sum::<usize>());
        wire.extend_from_slice(&(frame.len() as u32).to_le_bytes());
        for raw in &frame {
            wire.extend_from_slice(&(raw.len() as u32).to_le_bytes());
            wire.extend_from_slice(raw);
        }
        let s = stream.as_mut().expect("connected above");
        let outcome = async {
            s.write_all(&wire).await?;
            let accepted = s.read_u32_le().await?;
            let pending = s.read_u32_le().await?;
            Ok::<(u32, u32), std::io::Error>((accepted, pending))
        }
        .await;
        match outcome {
            Ok((accepted, pending)) => {
                if accepted == 0
                    && let Some(refused) = &refused
                {
                    note_refused(refused, frame.iter().map(alloy_primitives::keccak256).collect());
                }
                forwarded += frame.len() as u64;
                accepted_total += u64::from(accepted);
                if last_report.elapsed() >= Duration::from_secs(10) {
                    info!(target: "n42.h2.node", lane, forwarded, accepted = accepted_total, pool_pending = pending, "gossiped transactions handed to the ingest");
                    last_report = std::time::Instant::now();
                }
            }
            Err(err) => {
                debug!(target: "n42.h2.node", %err, %addr, lane, count = frame.len(), "ingest connection failed; reconnecting on the next frame");
                stream = None;
            }
        }
    }
}

#[cfg(test)]
#[path = "tx_source_tests.rs"]
pub(crate) mod tests;
