// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The swarm on its own task (`N42_GOSSIP_OFF_LOOP=1`).
//!
//! Inline, the validator's single consensus loop polls the libp2p swarm
//! itself: GossipSub's state machine, the decoding of every envelope and
//! native message (a vote's G2 signature decompression among them) and the
//! request-response bookkeeping all run on the thread that also verifies
//! votes and drives the engine. At 99 keys that is ~1,600 gossip deliveries a
//! block per node. Here a tokio task owns the swarm instead:
//!
//! * inbound: the task decodes and forwards [`TransportEvent`]s through a
//!   bounded channel ([`INBOUND_CAPACITY`]); when the loop falls behind, the
//!   task waits on the channel (back-pressure, no drops) and the swarm's own
//!   per-connection buffers absorb the rest. One task, one FIFO: events keep
//!   the order the swarm produced them in, so per-peer order is preserved;
//! * outbound publishes travel through a second bounded channel
//!   ([`PUBLISH_CAPACITY`]); a full one is a transient publish error, which
//!   the service already retries. A publish GossipSub refuses as transient
//!   (no peers on the topic yet, queues full) is retried by the task when the
//!   next swarm event arrives, up to [`RETRY_CAPACITY`];
//! * requests, responses, pushes and dials travel through an unbounded
//!   command channel: a dropped response would leave a peer waiting out its
//!   timeout, and the loop produces these at protocol rate.
//!
//! GossipSub is configured exactly as inline (`gov5_gossipsub_config`): only
//! which thread polls it changes.

use std::collections::{HashSet, VecDeque};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use alloy_primitives::B256;
use libp2p::gossipsub;
use libp2p::{Multiaddr, PeerId};
use tokio::sync::mpsc;

use crate::rpc::{BlockTxnsReply, BlockTxnsRequest, RangeRequest};
use crate::transport::{
    BlockRequestChannel, BlockTxnsChannel, PublishError, RangeRequestChannel, TransportCore,
    TransportEvent,
};

/// Events the task may have forwarded and the loop not yet taken.
pub const INBOUND_CAPACITY: usize = 4096;

/// Payload bytes nobody asked for (bodies pushed or gossiped, transactions) in
/// that channel: as many as the queue behind it holds
/// ([`crate::event_order::REST_BYTES`]).
const UNASKED_BYTES: usize = crate::event_order::REST_BYTES;

/// Publishes the loop may have queued and the task not yet taken.
pub const PUBLISH_CAPACITY: usize = 1024;

/// Transiently refused publishes the task keeps for a retry.
pub const RETRY_CAPACITY: usize = 1024;

/// When a consensus message refused with every send queue full is tried again:
/// after gossipsub's seen time, in which it takes the same bytes for a repeat.
const LOST_RETRY_AFTER: Duration = crate::config::SEEN_MESSAGES_TTL.saturating_add(Duration::from_secs(1));

/// When one that still met its own old id is tried again: gossipsub forgets an
/// expired id only when it notes another.
const LOST_AGAIN_AFTER: Duration = Duration::from_secs(2);

/// How often such a message is tried.
const LOST_TRIES: u8 = 16;

/// A consensus message nobody got though gossipsub noted it as published.
struct Lost {
    due: tokio::time::Instant,
    topic: PubTopic,
    data: Vec<u8>,
    tries: u8,
}

/// Which topic a queued publish goes to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PubTopic {
    /// The chain-bound v4 envelope topic.
    V4,
    /// gov5's native consensus topic.
    Native,
    /// The block-body topic.
    Block,
    /// The transaction topic.
    Tx,
    /// A mobile-verification topic.
    Mobile(crate::transport::MobileTopic),
}

/// What the loop asks the task to do, other than publish.
#[derive(Debug)]
pub(crate) enum Command {
    Dial(Multiaddr),
    SetHeight(u64),
    RequestBlock(PeerId, B256),
    RequestRange(PeerId, RangeRequest, u64),
    RequestTxns(PeerId, BlockTxnsRequest),
    RespondTxns(BlockTxnsChannel, BlockTxnsReply),
    RespondRange(RangeRequestChannel, Vec<Vec<u8>>),
    /// A range reply whose guard is held until it is sent.
    RespondRangeHolding(RangeRequestChannel, Vec<Vec<u8>>, crate::transport::ServeGuard),
    /// A range refused with the protocol's server-error code.
    RespondRangeError(RangeRequestChannel, String),
    RespondBlock(BlockRequestChannel, Option<alloy_primitives::Bytes>),
    RefuseBlock(BlockRequestChannel),
    /// A block reply whose guard is held until it is sent.
    RespondBlockHolding(BlockRequestChannel, Option<alloy_primitives::Bytes>, crate::transport::ServeGuard),
    /// A named-transactions reply whose guard is held until it is sent.
    RespondTxnsHolding(BlockTxnsChannel, BlockTxnsReply, crate::transport::ServeGuard),
    PushBlock(PeerId, alloy_primitives::Bytes),
    /// A direct vote (or hello) for one peer; see [`crate::rpc::VOTE_PROTOCOL`].
    SendVote(PeerId, crate::rpc::VoteRequest),
    /// What became of a held gossip message.
    ReportGossip(crate::transport::GossipDelivery, crate::transport::GossipCheck),
    /// Close every connection to a peer.
    Disconnect(PeerId),
    /// Hold consensus gossip for its receiver's verdict.
    HoldConsensusGossip,
    /// Take no gossip from a peer for now.
    Pause(PeerId),
    /// Take it again.
    Resume(PeerId),
    /// Disconnect a peer and refuse it for a time.
    RefuseFor(PeerId, Duration),
    /// A sync v1.1 request or reply.
    SyncV11(crate::sync_v11::peers::V11Command),
    /// Ask a peer for its view report (v1.4 V14-1).
    RequestViewReport(PeerId, B256),
    /// Answer a view-report request.
    RespondViewReport(crate::view_report::ViewReportChannel, Vec<u8>),
    /// Ask a peer for a certificate out of a view (the TC-gap rule).
    RequestViewCert(PeerId, u64),
    /// Answer a view-cert request.
    RespondViewCert(crate::view_cert::ViewCertChannel, crate::view_cert::ViewCertResponse),
    /// Send one consensus message over the AM42 transport.
    SendConsensusMsg(PeerId, Vec<u8>),
    /// Answer a consensus-message request.
    RespondConsensusMsg(crate::consensus_msg::ConsensusMsgChannel, u8),
}

/// What the loop reads of the task's state without asking it.
#[derive(Debug, Default)]
pub(crate) struct Shared {
    connected: Mutex<Vec<PeerId>>,
    mesh: AtomicUsize,
    native_mesh: AtomicUsize,
    queue_max: AtomicUsize,
    /// Payload bytes in the inbound channel that nobody asked for.
    unasked_bytes: AtomicUsize,
    poll_us: AtomicU64,
}

impl Shared {
    pub(crate) fn connected_count(&self) -> usize {
        self.connected.lock().map_or(0, |peers| peers.len())
    }

    pub(crate) fn connected_peer_ids(&self) -> Vec<PeerId> {
        self.connected.lock().map_or_else(|_| Vec::new(), |peers| peers.clone())
    }

    pub(crate) fn mesh_size(&self) -> usize {
        self.mesh.load(Ordering::Relaxed)
    }

    pub(crate) fn native_mesh_size(&self) -> usize {
        self.native_mesh.load(Ordering::Relaxed)
    }

    /// Counts `event`'s bytes in, unless they pass the bound; one payload is
    /// always taken, whatever its size.
    fn takes(&self, event: &TransportEvent) -> bool {
        let bytes = crate::event_order::droppable(event).unwrap_or(0);
        self.unasked_bytes
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |held| {
                (held == 0 || held.saturating_add(bytes) <= UNASKED_BYTES).then_some(held.saturating_add(bytes))
            })
            .is_ok()
    }

    /// `event` left the channel, or did not get in.
    fn taken(&self, event: &TransportEvent) {
        if let Some(bytes) = crate::event_order::droppable(event) {
            self.unasked_bytes.fetch_sub(bytes, Ordering::Relaxed);
        }
    }

    /// The deepest inbound queue and the swarm poll time since the last call.
    pub(crate) fn take_stats(&self) -> (usize, u64) {
        (
            self.queue_max.swap(0, Ordering::Relaxed),
            self.poll_us.swap(0, Ordering::Relaxed),
        )
    }
}

/// The loop's half: the channels to and from the task.
#[derive(Debug)]
pub(crate) struct OffLoop {
    commands: mpsc::UnboundedSender<Command>,
    publishes: mpsc::Sender<(PubTopic, Vec<u8>)>,
    inbound: mpsc::Receiver<TransportEvent>,
    shared: Arc<Shared>,
}

impl OffLoop {
    /// Moves `core` onto a task of the current tokio runtime.
    pub(crate) fn spawn(core: TransportCore) -> Self {
        let (commands, command_rx) = mpsc::unbounded_channel();
        let (publishes, publish_rx) = mpsc::channel(PUBLISH_CAPACITY);
        let (inbound_tx, inbound) = mpsc::channel(INBOUND_CAPACITY);
        let shared = Arc::new(Shared::default());
        tokio::spawn(pump(core, command_rx, publish_rx, inbound_tx, Arc::clone(&shared)));
        Self {
            commands,
            publishes,
            inbound,
            shared,
        }
    }

    pub(crate) fn shared(&self) -> &Shared {
        &self.shared
    }

    /// Queues a command; a stopped task drops it (the loop learns that the
    /// transport ended from `next_event`).
    pub(crate) fn command(&self, command: Command) {
        let _ = self.commands.send(command);
    }

    /// Queues a publish.
    pub(crate) fn publish(
        &self,
        topic: PubTopic,
        data: Vec<u8>,
    ) -> Result<gossipsub::MessageId, PublishError> {
        match self.publishes.try_send((topic, data)) {
            Ok(()) => Ok(gossipsub::MessageId::new(&[])),
            Err(_) => Err(PublishError::TaskBusy),
        }
    }

    pub(crate) async fn next_event(&mut self) -> Option<TransportEvent> {
        let event = self.inbound.recv().await?;
        self.shared.taken(&event);
        Some(event)
    }
}

/// A future with the time spent inside its `poll` calls.
struct Timed<F> {
    inner: Pin<Box<F>>,
    spent: Duration,
}

impl<F: Future> Future for Timed<F> {
    type Output = (F::Output, Duration);

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let at = Instant::now();
        let polled = self.inner.as_mut().poll(cx);
        self.spent += at.elapsed();
        match polled {
            Poll::Ready(output) => Poll::Ready((output, self.spent)),
            Poll::Pending => Poll::Pending,
        }
    }
}

async fn pump(
    mut core: TransportCore,
    mut commands: mpsc::UnboundedReceiver<Command>,
    mut publishes: mpsc::Receiver<(PubTopic, Vec<u8>)>,
    inbound: mpsc::Sender<TransportEvent>,
    shared: Arc<Shared>,
) {
    let mut retry: VecDeque<(PubTopic, Vec<u8>)> = VecDeque::new();
    let mut lost: VecDeque<Lost> = VecDeque::new();
    let mut connected: HashSet<PeerId> = HashSet::new();
    let mut requests = Requests::default();
    loop {
        if !requests.hand_up(&inbound) {
            return;
        }
        tokio::select! {
            biased;
            command = commands.recv() => match command {
                Some(command) => apply(&mut core, command),
                None => return,
            },
            publish = publishes.recv() => match publish {
                Some((topic, data)) => publish_or_keep(&mut core, topic, data, &mut retry, &mut lost),
                None => return,
            },
            // Requests wait for the loop to take from the channel.
            () = tokio::time::sleep(REQUESTS_AGAIN_AFTER), if !requests.waiting.is_empty() => {}
            (event, spent) = Timed { inner: Box::pin(core.next_event()), spent: Duration::ZERO } => {
                shared.poll_us.fetch_add(spent.as_micros() as u64, Ordering::Relaxed);
                let Some(event) = event else { return };
                match &event {
                    TransportEvent::PeerConnected(peer) => {
                        connected.insert(*peer);
                        publish_connected(&shared, &connected);
                    }
                    TransportEvent::PeerDisconnected(peer) => {
                        connected.remove(peer);
                        publish_connected(&shared, &connected);
                    }
                    _ => {}
                }
                shared.mesh.store(core.mesh_size(), Ordering::Relaxed);
                shared.native_mesh.store(core.native_mesh_size(), Ordering::Relaxed);
                if crate::event_order::asker_waits(&event).is_some() {
                    requests.push(event);
                } else {
                    match hand_up(&inbound, &shared, event).await {
                        HandedUp::Yes => {}
                        HandedUp::Dropped(left) => requests.push_left(left),
                        HandedUp::Closed => return,
                    }
                }
                let depth = inbound.max_capacity() - inbound.capacity();
                shared.queue_max.fetch_max(depth, Ordering::Relaxed);
                for _ in 0..lost.len() {
                    if let Some(message) = lost.pop_front() {
                        retry_lost(&mut core, message, &mut retry, &mut lost);
                    }
                }
                for _ in 0..retry.len() {
                    if let Some((topic, data)) = retry.pop_front() {
                        publish_or_keep(&mut core, topic, data, &mut retry, &mut lost);
                    }
                }
            }
        }
    }
}

/// Hashes of dropped bodies that wait for a place in the channel.
const LEFT_KEPT: usize = 256;

/// How soon requests that found the channel half full are tried again.
const REQUESTS_AGAIN_AFTER: Duration = Duration::from_millis(5);

/// Peers' requests on their way to the loop. They wait here, not in the
/// channel, once that is half full: as many as the peers have streams open for
/// ([`crate::event_order`]), so they never keep the task from the swarm. The
/// hashes of dropped bodies wait with them, [`LEFT_KEPT`] at most.
#[derive(Debug, Default)]
pub(crate) struct Requests {
    waiting: VecDeque<TransportEvent>,
    /// Those that wait when gone ones are looked for next.
    forget_at: usize,
    /// The hashes among them.
    left: usize,
}

impl Requests {
    pub(crate) fn push(&mut self, event: TransportEvent) {
        self.waiting.push_back(event);
        if self.waiting.len() >= self.forget_at.max(crate::event_order::REQUESTS_KEPT) {
            self.waiting.retain(|event| crate::event_order::asker_waits(event) != Some(false));
            self.forget_at = 2 * self.waiting.len();
        }
    }

    /// Keeps what a dropped body left, while there is a place.
    fn push_left(&mut self, left: Option<(PeerId, B256)>) {
        if let Some((peer, block_hash)) = left
            && self.left < LEFT_KEPT
        {
            self.left += 1;
            self.waiting.push_back(TransportEvent::BodyDropped { peer, block_hash });
        }
    }

    /// Hands up what the channel has room for, without the requests nobody
    /// waits for any more; `false` when the loop is gone.
    pub(crate) fn hand_up(&mut self, inbound: &mpsc::Sender<TransportEvent>) -> bool {
        while inbound.capacity() > inbound.max_capacity() / 2 {
            let Some(event) = self.waiting.pop_front() else { return true };
            if matches!(event, TransportEvent::BodyDropped { .. }) {
                self.left -= 1;
            }
            if crate::event_order::asker_waits(&event) == Some(false) {
                continue;
            }
            if matches!(inbound.try_send(event), Err(mpsc::error::TrySendError::Closed(_))) {
                return false;
            }
        }
        !inbound.is_closed()
    }
}

/// What became of an event on its way to the loop.
#[derive(Debug)]
enum HandedUp {
    /// It is in the channel.
    Yes,
    /// It gave way; a judged body leaves its hash.
    Dropped(Option<(PeerId, B256)>),
    /// The loop is gone.
    Closed,
}

/// Hands `event` to the loop.
///
/// Back-pressure, not drops: a consensus message and an answer are never
/// discarded here. What nobody asked for (transactions, gossiped and
/// pushed bodies) is, once the channel is half full or holds
/// [`UNASKED_BYTES`] of it: it neither waits nor takes the places a vote or a
/// timeout needs. Answers are as many as this node's own requests, and further
/// ones for a hash already judged are not handed up.
async fn hand_up(inbound: &mpsc::Sender<TransportEvent>, shared: &Shared, event: TransportEvent) -> HandedUp {
    if !crate::event_order::gives_way(&event) {
        return if inbound.send(event).await.is_ok() { HandedUp::Yes } else { HandedUp::Closed };
    }
    if inbound.is_closed() {
        return HandedUp::Closed;
    }
    if inbound.capacity() <= inbound.max_capacity() / 2 || !shared.takes(&event) {
        return HandedUp::Dropped(crate::event_order::left_of(&event));
    }
    match inbound.try_send(event) {
        Ok(()) => HandedUp::Yes,
        Err(mpsc::error::TrySendError::Closed(_)) => HandedUp::Closed,
        Err(mpsc::error::TrySendError::Full(event)) => {
            shared.taken(&event);
            HandedUp::Dropped(crate::event_order::left_of(&event))
        }
    }
}

fn publish_connected(shared: &Shared, connected: &HashSet<PeerId>) {
    if let Ok(mut peers) = shared.connected.lock() {
        *peers = connected.iter().copied().collect();
    }
}

/// Tries a lost message again when it is due. The same bytes may still be a
/// duplicate; that is no success here.
fn retry_lost(
    core: &mut TransportCore,
    mut message: Lost,
    retry: &mut VecDeque<(PubTopic, Vec<u8>)>,
    lost: &mut VecDeque<Lost>,
) {
    let now = tokio::time::Instant::now();
    if message.due > now {
        lost.push_back(message);
        return;
    }
    match core.publish_raw(message.topic, message.data.clone()) {
        Err(err) if err.is_already_published() => {
            message.tries += 1;
            if message.tries < LOST_TRIES {
                message.due = now + LOST_AGAIN_AFTER;
                lost.push_back(message);
            }
        }
        Err(err) if err.is_lost_to_full_queues() => {
            message.due = now + LOST_RETRY_AFTER;
            lost.push_back(message);
        }
        Err(err) if err.is_transient() => retry.push_back((message.topic, message.data)),
        Ok(_) | Err(_) => {}
    }
}

fn publish_or_keep(
    core: &mut TransportCore,
    topic: PubTopic,
    data: Vec<u8>,
    retry: &mut VecDeque<(PubTopic, Vec<u8>)>,
    lost: &mut VecDeque<Lost>,
) {
    match core.publish_raw(topic, data.clone()) {
        Ok(_) => {}
        Err(err) if err.is_already_published() => {}
        Err(err) if err.is_lost_to_full_queues() => {
            // Bodies and transactions have other ways; a consensus message
            // is held until gossipsub takes the same bytes again.
            tracing::warn!(target: "n42.h2.net", ?topic, "every peer's send queue is full; nobody got the message");
            if matches!(topic, PubTopic::V4 | PubTopic::Native) {
                lost.push_back(Lost { due: tokio::time::Instant::now() + LOST_RETRY_AFTER, topic, data, tries: 0 });
                while lost.len() > RETRY_CAPACITY {
                    lost.pop_front();
                }
            }
        }
        Err(err) if err.is_transient() => {
            retry.push_back((topic, data));
            while retry.len() > RETRY_CAPACITY {
                retry.pop_front();
            }
        }
        Err(err) => {
            tracing::debug!(target: "n42.h2.net", ?topic, %err, "publish refused");
        }
    }
}

fn apply(core: &mut TransportCore, command: Command) {
    match command {
        Command::Dial(addr) => {
            if let Err(err) = core.dial(addr) {
                tracing::debug!(target: "n42.h2.net", %err, "dial refused");
            }
        }
        Command::SetHeight(height) => core.set_advertised_height(height),
        Command::RequestBlock(peer, hash) => core.request_block(peer, hash),
        Command::RequestRange(peer, request, max_bytes) => core.request_range_bounded(peer, request, max_bytes),
        Command::RequestTxns(peer, request) => core.request_block_txns(peer, request),
        Command::RespondTxns(channel, reply) => core.respond_block_txns(channel, reply),
        Command::RespondRange(channel, rlps) => core.respond_range(channel, rlps),
        Command::RespondRangeHolding(channel, rlps, guard) => core.respond_range_holding(channel, rlps, guard),
        Command::RespondRangeError(channel, message) => core.respond_range_error(channel, message),
        Command::RespondBlock(channel, rlp) => core.respond_block(channel, rlp),
        Command::RefuseBlock(channel) => core.respond_block_busy(channel),
        Command::RespondBlockHolding(channel, rlp, guard) => core.respond_block_holding(channel, rlp, guard),
        Command::RespondTxnsHolding(channel, reply, guard) => core.respond_block_txns_holding(channel, reply, guard),
        Command::PushBlock(peer, rlp) => core.push_block(peer, rlp),
        Command::SendVote(peer, request) => core.send_vote(peer, request),
        Command::ReportGossip(delivery, check) => core.report_gossip(delivery, check),
        Command::Disconnect(peer) => core.disconnect(peer),
        Command::HoldConsensusGossip => core.hold_consensus_gossip(),
        Command::Pause(peer) => core.pause(peer),
        Command::Resume(peer) => core.resume(peer),
        Command::RefuseFor(peer, time) => core.refuse_for(peer, time),
        Command::SyncV11(command) => core.apply_v11(command),
        Command::RequestViewReport(peer, nonce) => core.request_view_report(peer, nonce),
        Command::RespondViewReport(channel, body) => core.respond_view_report(channel, body),
        Command::RequestViewCert(peer, view) => core.request_view_cert(peer, view),
        Command::RespondViewCert(channel, reply) => core.respond_view_cert(channel, reply),
        Command::SendConsensusMsg(peer, envelope) => core.send_consensus_msg(peer, envelope),
        Command::RespondConsensusMsg(channel, code) => core.respond_consensus_msg(channel, code),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::body_check::BodyRoad;

    /// Pushed bodies, judged or not, and transactions, however many come and
    /// with nobody taking them, neither hold up the task nor fill the channel:
    /// the consensus messages after them go in at once.
    #[tokio::test]
    async fn what_nobody_asked_for_leaves_the_channel_open_for_consensus() {
        let (inbound, mut taken) = mpsc::channel(INBOUND_CAPACITY);
        let shared = Shared::default();
        let peer = PeerId::random();
        let hello = || TransportEvent::VoteHello { peer: PeerId::random(), index: 0, signature: [0; 96] };
        let all = async {
            for _ in 0..2 * INBOUND_CAPACITY {
                let road = BodyRoad::Push { peer };
                let body = TransportEvent::BodyRefused { peer, road, block_hash: None, reason: "wrong".into() };
                assert!(!matches!(hand_up(&inbound, &shared, body).await, HandedUp::Closed));
                let chunk = crate::rpc::BlockChunk { fork_digest: [0; 4], rlp: Default::default() };
                assert!(!matches!(hand_up(&inbound, &shared, TransportEvent::BlockPushed { peer, chunk }).await, HandedUp::Closed));
                assert!(!matches!(hand_up(&inbound, &shared, TransportEvent::Transactions { from: None, data: vec![0] }).await, HandedUp::Closed));
            }
            for _ in 0..INBOUND_CAPACITY / 2 {
                assert!(!matches!(hand_up(&inbound, &shared, hello()).await, HandedUp::Closed));
            }
        };
        tokio::time::timeout(Duration::from_secs(20), all).await.expect("nothing waited");
        let mut heard = 0;
        while let Ok(event) = taken.try_recv() {
            heard += usize::from(matches!(event, TransportEvent::VoteHello { .. }));
        }
        assert_eq!(heard, INBOUND_CAPACITY / 2);
        drop(taken);
        assert!(matches!(hand_up(&inbound, &shared, hello()).await, HandedUp::Closed));
    }

    /// Judged pushes of 64 MiB with nobody taking: the channel holds its bound
    /// of them, the others leave their hash, and a consensus message still goes
    /// in. What is taken makes room again.
    #[tokio::test]
    async fn bodies_nobody_asked_for_are_bounded_in_bytes() {
        const LEN: usize = 64 << 20;
        let (inbound, taken) = mpsc::channel(INBOUND_CAPACITY);
        let shared = Arc::new(Shared::default());
        let mut loops = OffLoop {
            commands: mpsc::unbounded_channel().0,
            publishes: mpsc::channel(1).0,
            inbound: taken,
            shared: Arc::clone(&shared),
        };
        let peer = PeerId::random();
        // Every copy shares one buffer.
        let rlp = alloy_primitives::Bytes::from(vec![0u8; LEN]);
        let judged = |n: u64| {
            let block = crate::block_gossip::RawGossipBlock {
                block_hash: B256::from(alloy_primitives::U256::from(n)),
                header: Default::default(),
                transactions: Vec::new(),
                rewards: Vec::new(),
                withdrawals: Vec::new(),
                bal: None,
            };
            let body = Box::new(crate::body_check::CheckedBody { block, rlp: rlp.clone() });
            TransportEvent::BodyChecked { road: BodyRoad::Push { peer }, body }
        };
        let fit = (UNASKED_BYTES / LEN) as u64;
        let mut requests = Requests::default();
        for n in 0..fit + LEFT_KEPT as u64 + 10 {
            match hand_up(&inbound, &shared, judged(n)).await {
                HandedUp::Yes => assert!(n < fit),
                HandedUp::Dropped(left) => {
                    assert!(n >= fit);
                    assert_eq!(left, Some((peer, B256::from(alloy_primitives::U256::from(n)))));
                    requests.push_left(left);
                }
                HandedUp::Closed => panic!("open"),
            }
        }
        assert_eq!(shared.unasked_bytes.load(Ordering::Relaxed), UNASKED_BYTES);
        assert_eq!(requests.waiting.len(), LEFT_KEPT);
        let hello = TransportEvent::VoteHello { peer, index: 0, signature: [0; 96] };
        assert!(matches!(hand_up(&inbound, &shared, hello).await, HandedUp::Yes));
        assert!(requests.hand_up(&inbound));
        assert_eq!((requests.waiting.len(), requests.left), (0, 0));
        assert!(matches!(loops.next_event().await, Some(TransportEvent::BodyChecked { .. })));
        assert!(matches!(hand_up(&inbound, &shared, judged(0)).await, HandedUp::Yes));
        for _ in 0..fit as usize + 1 + LEFT_KEPT {
            loops.next_event().await.expect("one more");
        }
        assert_eq!(shared.unasked_bytes.load(Ordering::Relaxed), 0);
    }
}
