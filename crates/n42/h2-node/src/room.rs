// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The validator's free-space guard (`--room`, [`n42_disk_room`]): its own
//! disks and, asked over the engine port, those of its execution layer, which
//! may lie elsewhere. The validator ends first for either; the layer waits for
//! it (`bin/n42/src/room.rs`).

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use n42_disk_room::{Guard, Room};
use n42_h2_el_rpc::transport::{JsonRpcTransport, METHOD_NOT_FOUND, TransportError};
use tracing::warn;

/// The execution layer's last reading (`bin/n42/src/engine_ext.rs`).
pub const DISK_ROOM_METHOD: &str = "n42Engine_diskRoom";

/// Looks every `every` until a disk of this validator or of its execution
/// layer has too little room, and answers what was found. A layer that doesn't
/// know the call is asked once and warned about; one that doesn't answer, or
/// that has its guard off, says nothing about its disks.
pub async fn too_little<T: JsonRpcTransport>(mut guard: Guard, mut layer: Option<T>, every: Duration) -> Room {
    loop {
        if let Some(room) = guard.look().filter(Room::is_too_little) {
            return room;
        }
        let answer = match &layer {
            Some(layer) => layer.call(DISK_ROOM_METHOD, Vec::new()).await,
            None => Ok(serde_json::Value::Null),
        };
        match answer {
            Ok(answer) => {
                if let Ok(Some(room)) = serde_json::from_value::<Option<Room>>(answer)
                    && room.is_too_little()
                {
                    n42_disk_room::say_last(&format!("{} is on the disk of the execution layer, which has too little room", room.place));
                    return room;
                }
            }
            Err(TransportError::Rpc(err)) if err.code == METHOD_NOT_FOUND => {
                n42_disk_room::aside(|| {
                    warn!(target: "n42.room", "the execution layer doesn't know {DISK_ROOM_METHOD}: only this validator's own disks are looked at");
                });
                layer = None;
            }
            Err(_) => {}
        }
        tokio::time::sleep(every).await;
    }
}

/// The end where the loop doesn't take the last line in time: `stop` tells the
/// engine to sign nothing more, then `say` gives the last line, however long
/// the output takes it. A signature the engine was making leaves meanwhile.
pub fn end_late(stop: &AtomicBool, say: impl FnOnce()) {
    stop.store(true, Ordering::SeqCst);
    std::thread::sleep(Duration::from_millis(100));
    say();
}

/// Runs [`too_little`] on a thread of its own, whatever the validator's loop
/// waits for, and hands the answer to `end`.
pub fn watch<T, F>(guard: Guard, layer: Option<T>, end: F) -> std::io::Result<()>
where
    T: JsonRpcTransport + 'static,
    F: FnOnce(Room) + Send + 'static,
{
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    std::thread::Builder::new()
        .name("room".to_owned())
        .spawn(move || end(runtime.block_on(too_little(guard, layer, n42_disk_room::LOOK_EVERY))))?;
    Ok(())
}
