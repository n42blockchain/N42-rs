// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::room::{DISK_ROOM_METHOD, end_late, too_little};
use n42_disk_room::{Guard, Room};
use n42_h2_el_rpc::transport::{JsonRpcTransport, METHOD_NOT_FOUND, RpcError, TransportError};
use serde_json::{Value, json};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicU64, Ordering},
};
use std::time::Duration;

const EVERY: Duration = Duration::from_millis(5);
const MIB: u64 = 1 << 20;

/// Answers with the scripted results, then with the last one again.
#[derive(Clone)]
struct Layer(Arc<Mutex<Vec<Result<Value, i64>>>>, Arc<AtomicU64>);

impl Layer {
    fn new(answers: Vec<Result<Value, i64>>) -> Self {
        Self(Arc::new(Mutex::new(answers)), Arc::default())
    }
    fn asked(&self) -> u64 {
        self.1.load(Ordering::Relaxed)
    }
}

#[async_trait::async_trait]
impl JsonRpcTransport for Layer {
    async fn call(&self, method: &str, params: Vec<Value>) -> Result<Value, TransportError> {
        assert_eq!((method, params.len()), (DISK_ROOM_METHOD, 0));
        self.1.fetch_add(1, Ordering::Relaxed);
        let mut answers = self.0.lock().expect("answers");
        let answer = if answers.len() > 1 { answers.remove(0) } else { answers[0].clone() };
        answer.map_err(|code| match code {
            0 => TransportError::Transport("timed out".into()),
            code => TransportError::Rpc(RpcError { code, message: "no".into() }),
        })
    }
}

fn reading(free: u64) -> Value {
    json!({ "place": "/layer", "freeBytes": free, "limitBytes": 1024 * MIB })
}

/// A guard over one disk with `free` bytes.
fn own(free: &Arc<AtomicU64>) -> Guard {
    let free = Arc::clone(free);
    Guard::with_probe(1024, vec!["/own".into()], move |_| Ok(free.load(Ordering::Relaxed)))
}

fn plenty() -> Arc<AtomicU64> {
    Arc::new(AtomicU64::new(9000 * MIB))
}

/// The answer within a second, if any.
async fn soon(guard: Guard, layer: Option<Layer>) -> Option<Room> {
    tokio::time::timeout(Duration::from_secs(1), too_little(guard, layer, EVERY)).await.ok()
}

#[tokio::test]
async fn its_own_disk_ends_the_validator_once_it_shrinks() {
    let free = plenty();
    let found = tokio::spawn(too_little(own(&free), None::<Layer>, EVERY));
    tokio::time::sleep(EVERY * 10).await;
    assert!(!found.is_finished(), "there is room");
    free.store(1023 * MIB, Ordering::Relaxed);
    let room = tokio::time::timeout(Duration::from_secs(1), found).await.expect("soon").expect("no panic");
    assert_eq!((room.place.as_str(), room.free_bytes), ("/own", 1023 * MIB));
}

#[tokio::test]
async fn the_layers_disk_alone_ends_the_validator() {
    let layer = Layer::new(vec![Ok(reading(5000 * MIB)), Err(0), Ok(Value::Null), Ok(reading(1000 * MIB))]);
    let room = soon(own(&plenty()), Some(layer.clone())).await.expect("found");
    assert_eq!((room.place.as_str(), room.free_bytes, room.limit_bytes), ("/layer", 1000 * MIB, 1024 * MIB));
    assert_eq!(layer.asked(), 4, "neither a failed call nor a layer without a guard ends it");
}

#[tokio::test]
async fn an_old_layer_is_asked_once_and_the_own_disks_count_on() {
    let layer = Layer::new(vec![Err(METHOD_NOT_FOUND)]);
    let free = plenty();
    let found = tokio::spawn(too_little(own(&free), Some(layer.clone()), EVERY));
    tokio::time::sleep(EVERY * 20).await;
    assert!(!found.is_finished());
    assert_eq!(layer.asked(), 1);
    free.store(0, Ordering::Relaxed);
    assert_eq!(tokio::time::timeout(Duration::from_secs(1), found).await.expect("soon").expect("no panic").place, "/own");
}

#[tokio::test]
async fn a_layer_that_answers_nonsense_or_not_at_all_ends_nothing() {
    for answer in [Ok(json!({ "free": 1 })), Ok(json!(0)), Err(0), Ok(Value::Null)] {
        assert_eq!(soon(own(&plenty()), Some(Layer::new(vec![answer]))).await, None);
    }
}

#[tokio::test]
async fn an_own_disk_that_cannot_be_looked_at_ends_nothing() {
    let guard = Guard::with_probe(1024, vec!["/own".into()], |_| Err(std::io::ErrorKind::PermissionDenied.into()));
    assert_eq!(soon(guard, None).await, None);
}

#[test]
fn the_late_end_stops_the_signatures_before_an_output_that_blocks() {
    let (stop, (said, blocked)) = (Arc::new(AtomicBool::new(false)), std::sync::mpsc::channel());
    let (go_on, wait) = std::sync::mpsc::channel::<()>();
    let flag = Arc::clone(&stop);
    let end = std::thread::spawn(move || {
        end_late(&flag, || {
            said.send(()).expect("the test waits");
            let _ = wait.recv();
        });
    });
    blocked.recv_timeout(Duration::from_secs(5)).expect("the output is reached");
    assert!(stop.load(Ordering::SeqCst), "the output blocks and the engine still signs");
    drop(go_on);
    end.join().expect("no panic");
}
