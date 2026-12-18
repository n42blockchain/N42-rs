// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! TEST ONLY: one gossip peer that floods a devnet with consensus messages
//! which pass the transport's stateless checks (they decode, every field is
//! in range, the view is current) but carry signatures that do not verify.
//!
//! Each message is distinct (random block hash or random high-QC hash), so
//! GossipSub's message-id cache never deduplicates it. Timeouts at the
//! current view cost every member one BLS verification; votes at the current
//! view cost the leader one. Written for the drop-body / pump-flood
//! correctness test (`scripts/dropbody-pump/`); never point it at a live chain.
//!
//! ```text
//! cargo run --release -p n42-h2-net --features test-tools --example pump_flood -- \
//!     --chain-id 1144 --genesis 0x<hash> --validators 4 \
//!     --peer /ip4/127.0.0.1/tcp/<port>/p2p/<id> --rpc 127.0.0.1:<el http port> \
//!     --rate 5000 --duration 60 --kinds timeout,vote
//! ```
//!
//! The current view is read once a second from the execution layer's head
//! header (`extraData` = `N42H || view u64 LE || ...`, profile 1); messages
//! go to views head..head+`--view-span`.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

use alloy_primitives::{keccak256, B256};
use n42_h2_net::{H2V4Transport, TransportConfig};
use n42_h2_primitives::consensus::H2V4ChainIdentity;
use n42_h2_primitives::{BlsSecretKey, BlsSignature};
use n42_h2_wire::h2_wire::{
    decode_gov5_gossip_message, encode_gov5_gossip_message, H2Message, H2QuorumCertificate, H2Timeout, H2Vote,
};

const USAGE: &str = "\
pump_flood -- TEST ONLY consensus-message flood for a devnet

  --chain-id <u64>      devnet chain id
  --genesis <0x...>     devnet genesis hash
  --validators <n>      validator set size (signer indices 0..n)
  --peer <multiaddr>    member to dial (repeatable)
  --rpc <host:port>     an execution layer's HTTP JSON-RPC, read for the head view
  --rate <msgs/s>       target publish rate (default 5000)
  --duration <s>        flood length after the first peer connects (default 60)
  --warmup <s>          wait after the first connection before flooding (default 10)
  --kinds <list>        timeout,vote (default both)
  --view-span <n>       views head..head+n receive messages (default 3)
  --sigs <n>            pre-made signatures (default 1024)
  --node-key <path>     libp2p secp256k1 identity (hex file), e.g. a stopped member's node.key: the
                        flood then arrives over a MEMBER connection (the Byzantine-member case)
  --bls-key <path>      the member's BLS secret (hex file): with --valid-every, VALID copies too
  --signer <i>          the member's validator index (the signer of the valid copies)
  --valid-every <n>     every n-th message is validly signed by --signer (0 = none, the default):
                        votes for random block hashes (equivocation roots) and timeouts with
                        random genesis-shaped high QCs; the rest verify for nobody
  --profile <p>         gov5 (default, gov5 legacy preimages) or h2v4 (chain-bound H2-v4)
";

fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .with_writer(std::io::stderr)
        .init();

    let mut chain_id = None;
    let mut genesis: Option<B256> = None;
    let mut n_validators: u32 = 4;
    let mut peers = Vec::new();
    let mut rpc = None;
    let mut rate: u64 = 5000;
    let mut duration: u64 = 60;
    let mut warmup: u64 = 10;
    let mut kinds = vec!["timeout".to_string(), "vote".to_string()];
    let mut view_span: u64 = 3;
    let mut n_sigs: usize = 1024;
    let mut node_key: Option<String> = None;
    let mut bls_key: Option<String> = None;
    let mut signer: Option<u32> = None;
    let mut valid_every: u64 = 0;
    let mut profile_name = "gov5".to_string();
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        let mut value = || args.next().ok_or_else(|| format!("{arg} needs a value"));
        match arg.as_str() {
            "--chain-id" => chain_id = Some(value()?.parse::<u64>()?),
            "--genesis" => genesis = Some(value()?.trim_start_matches("0x").parse()?),
            "--validators" => n_validators = value()?.parse()?,
            "--peer" => peers.push(value()?),
            "--rpc" => rpc = Some(value()?),
            "--rate" => rate = value()?.parse()?,
            "--duration" => duration = value()?.parse()?,
            "--warmup" => warmup = value()?.parse()?,
            "--kinds" => kinds = value()?.split(',').map(str::to_string).collect(),
            "--view-span" => view_span = value()?.parse()?,
            "--sigs" => n_sigs = value()?.parse()?,
            "--node-key" => node_key = Some(value()?),
            "--bls-key" => bls_key = Some(value()?),
            "--signer" => signer = Some(value()?.parse()?),
            "--valid-every" => valid_every = value()?.parse()?,
            "--profile" => profile_name = value()?,
            "-h" | "--help" => {
                eprintln!("{USAGE}");
                return Ok(());
            }
            other => return Err(format!("unknown argument {other}\n\n{USAGE}").into()),
        }
    }
    let identity = H2V4ChainIdentity {
        chain_id: chain_id.ok_or("--chain-id is required")?,
        genesis_hash: genesis.ok_or("--genesis is required")?,
    };
    let rpc = rpc.ok_or("--rpc is required")?;
    use n42_h2_consensus::protocol::quorum::ConsensusSigningProfile;
    let profile = match profile_name.as_str() {
        "gov5" => ConsensusSigningProfile::Gov5Legacy,
        "h2v4" => ConsensusSigningProfile::H2V4(identity),
        other => return Err(format!("--profile {other}: gov5 or h2v4").into()),
    };
    let valid_key = match (valid_every, &bls_key, signer) {
        (0, _, _) => None,
        (_, Some(path), Some(signer)) => {
            let hex_secret = std::fs::read_to_string(path)?;
            let mut bytes = [0u8; 32];
            hex::decode_to_slice(hex_secret.trim().trim_start_matches("0x"), &mut bytes)?;
            Some((BlsSecretKey::from_bytes(&bytes)?, signer))
        }
        _ => return Err("--valid-every needs --bls-key and --signer".into()),
    };
    if peers.is_empty() {
        return Err("give at least one --peer".into());
    }

    // Signatures that decode (valid G2 points) but are by a key outside the
    // set, over unrelated bytes: none of them verifies for any member.
    let started = Instant::now();
    let key = BlsSecretKey::random()?;
    let sigs: Vec<BlsSignature> =
        (0..n_sigs.max(1)).map(|i| key.sign(keccak256((i as u64).to_le_bytes()).as_slice())).collect();
    println!("flood: {} signatures made in {} ms", sigs.len(), started.elapsed().as_millis());

    let mut rng = XorShift(0x9e37_79b9_7f4a_7c15 ^ started.elapsed().as_nanos() as u64 ^ std::process::id() as u64);
    let make = |kind: &str, view: u64, index: u32, valid: bool, rng: &mut XorShift| -> H2Message {
        let hash = B256::from(keccak256(rng.next().to_le_bytes()));
        let (sig, index) = match (&valid_key, valid) {
            (Some((key, signer)), true) => {
                let message =
                    if kind == "vote" { profile.vote_message(view, hash) } else { profile.timeout_message(view) };
                (profile.sign(key, &message), *signer)
            }
            _ => (sigs[(rng.next() as usize) % sigs.len()].clone(), index),
        };
        match kind {
            "vote" => H2Message::Vote(H2Vote { view, block_hash: hash, voter: index, signature: sig, high_tc: None }),
            _ => H2Message::Timeout(H2Timeout {
                view,
                // A genesis-shaped high QC (view 0 crosses with an empty
                // bitmap); its random hash makes every Timeout distinct.
                high_qc: H2QuorumCertificate {
                    view: 0,
                    block_hash: hash,
                    aggregate_signature: Vec::new(),
                    signers_bitmap: Vec::new(),
                },
                sender: index,
                signature: sig,
                high_tc: None,
            }),
        }
    };
    // Self-check: what goes out decodes and passes the profile-1 verdict.
    for kind in &kinds {
        let message = make(kind, 10, 0, valid_every > 0, &mut rng);
        let bytes = encode_gov5_gossip_message(&message)?;
        let decoded = decode_gov5_gossip_message(&bytes)?;
        let verdict = n42_h2_net::validate::consensus_verdict_for(&decoded, n_validators as usize, 0);
        println!("flood: self-check {kind}: {} bytes, decodes, profile-1 verdict {verdict:?}", bytes.len());
    }

    let mut config = TransportConfig::new(identity);
    for peer in &peers {
        config = config.with_peer(peer.parse()?);
    }
    let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build()?;
    runtime.block_on(async move {
        let mut transport = match &node_key {
            Some(path) => {
                let mut bytes = hex::decode(std::fs::read_to_string(path)?.trim().trim_start_matches("0x"))?;
                let secret = libp2p::identity::secp256k1::SecretKey::try_from_bytes(&mut bytes)?;
                H2V4Transport::with_keypair(config, libp2p::identity::secp256k1::Keypair::from(secret).into())?
            }
            None => H2V4Transport::new(config)?,
        };
        println!("flood: peer id {}", transport.local_peer_id());
        let t0 = Instant::now();
        let mut connected_at: Option<Instant> = None;
        let mut flood_start: Option<Instant> = None;
        let mut head_view = 0u64;
        let mut last_head_read = Instant::now() - Duration::from_secs(10);
        let mut last_report = Instant::now();
        let (mut sent, mut refused, mut sent_total, mut refused_total) = (0u64, 0u64, 0u64, 0u64);
        let mut valid_sent = 0u64;
        let mut owed = 0f64;
        let mut last_tick = Instant::now();
        let mut k = 0u64;
        loop {
            // Drive the swarm: a short poll so publishes go out.
            while let Ok(event) = tokio::time::timeout(Duration::from_micros(200), transport.next_event()).await {
                match event {
                    Some(n42_h2_net::TransportEvent::PeerConnected(peer)) => {
                        println!("flood: +{:.1}s connected {peer}", t0.elapsed().as_secs_f64());
                        connected_at.get_or_insert_with(Instant::now);
                    }
                    Some(n42_h2_net::TransportEvent::PeerDisconnected(peer)) => {
                        println!("flood: +{:.1}s disconnected {peer}", t0.elapsed().as_secs_f64());
                    }
                    Some(_) => {}
                    None => return Err::<(), Box<dyn std::error::Error>>("transport ended".into()),
                }
            }
            if last_head_read.elapsed() >= Duration::from_secs(1) {
                last_head_read = Instant::now();
                if let Some(view) = head_view_of(&rpc) {
                    head_view = view;
                }
            }
            let Some(connected) = connected_at else {
                if t0.elapsed() > Duration::from_secs(60) {
                    return Err("no peer connected within 60 s".into());
                }
                continue;
            };
            if connected.elapsed() < Duration::from_secs(warmup) || head_view == 0 {
                last_tick = Instant::now();
                continue;
            }
            let start = *flood_start.get_or_insert_with(|| {
                println!(
                    "FLOOD START unix_ms={} head_view={head_view} rate={rate}/s kinds={kinds:?}",
                    unix_ms()
                );
                Instant::now()
            });
            if start.elapsed() >= Duration::from_secs(duration) {
                println!(
                    "FLOOD END unix_ms={} sent={sent_total} refused={refused_total} valid={valid_sent} over {:.1}s",
                    unix_ms(),
                    start.elapsed().as_secs_f64()
                );
                return Ok(());
            }
            owed += last_tick.elapsed().as_secs_f64() * rate as f64;
            last_tick = Instant::now();
            let batch = (owed as u64).min(rate.max(1));
            owed -= batch as f64;
            for _ in 0..batch {
                let kind = &kinds[(k as usize) % kinds.len()];
                let view = head_view + (k / kinds.len() as u64) % (view_span + 1);
                let index = (rng.next() % n_validators as u64) as u32;
                let valid = valid_every > 0 && k.is_multiple_of(valid_every);
                k += 1;
                match transport.publish_native(&make(kind, view, index, valid, &mut rng)) {
                    Ok(_) => {
                        sent += 1;
                        valid_sent += u64::from(valid);
                    }
                    Err(_) => refused += 1,
                }
            }
            if last_report.elapsed() >= Duration::from_secs(1) {
                println!(
                    "flood: +{:.1}s unix_ms={} head_view={head_view} sent/s={sent} refused/s={refused}",
                    start.elapsed().as_secs_f64(),
                    unix_ms()
                );
                sent_total += sent;
                refused_total += refused;
                sent = 0;
                refused = 0;
                last_report = Instant::now();
            }
        }
    })
}

fn unix_ms() -> u128 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis())
}

/// The view in the execution layer's head header (`N42H || view u64 LE`).
fn head_view_of(addr: &str) -> Option<u64> {
    let body = r#"{"jsonrpc":"2.0","id":1,"method":"eth_getBlockByNumber","params":["latest",false]}"#;
    let mut stream = TcpStream::connect(addr).ok()?;
    stream.set_read_timeout(Some(Duration::from_secs(2))).ok()?;
    let request = format!(
        "POST / HTTP/1.0\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(request.as_bytes()).ok()?;
    let mut reply = String::new();
    stream.read_to_string(&mut reply).ok()?;
    let at = reply.find("\"extraData\":\"0x")? + "\"extraData\":\"0x".len();
    let hex_view = reply.get(at + 8..at + 24)?; // skip "N42H" (4 bytes = 8 hex digits)
    let bytes = hex::decode(hex_view).ok()?;
    Some(u64::from_le_bytes(bytes.try_into().ok()?))
}

struct XorShift(u64);

impl XorShift {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
}
