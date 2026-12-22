// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::*;

fn tmp(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("n42-frame-log-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

fn id(n: u8) -> B256 {
    B256::repeat_byte(n)
}

fn wait_durable(log: &FrameLog, ids: &[B256]) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while ids.iter().any(|id| log.status(id) != FrameStatus::Durable) {
        assert!(Instant::now() < deadline, "durable in time");
        std::thread::sleep(Duration::from_millis(1));
    }
}

fn small(segment_bytes: u64, keep: usize) -> FrameLogConfig {
    FrameLogConfig { segment_bytes, keep_segments: keep, ..FrameLogConfig::default() }
}

#[test]
fn a_record_round_trips_and_every_damage_is_caught() {
    let payload = vec![0xabu8; 1000];
    let mut buf = Vec::new();
    encode_record(&id(1), &payload, &mut buf);
    assert_eq!(buf.len(), RECORD_HEADER + payload.len());
    let (got, body, len) = decode_record(&buf).expect("decodes");
    assert_eq!((got, body, len), (id(1), payload.as_slice(), buf.len()));
    // Two records back to back read one at a time.
    encode_record(&id(2), b"xy", &mut buf);
    let (second, body, _) = decode_record(&buf[len..]).expect("second");
    assert_eq!((second, body), (id(2), &b"xy"[..]));
    // Short anywhere: in the header, in the payload.
    assert_eq!(decode_record(&buf[..10]), Err(RecordError::Short));
    assert_eq!(decode_record(&buf[..len - 1]), Err(RecordError::Short));
    // A flipped payload byte, id byte or checksum byte.
    for at in [RECORD_HEADER + 5, 9, 41] {
        let mut bad = buf[..len].to_vec();
        bad[at] ^= 1;
        assert_eq!(decode_record(&bad), Err(RecordError::Checksum), "byte {at}");
    }
    let mut bad = buf.clone();
    bad[0] ^= 1;
    assert_eq!(decode_record(&bad), Err(RecordError::Magic));
    let mut bad = buf;
    bad[4..8].copy_from_slice(&(MAX_RECORD_PAYLOAD as u32 + 1).to_le_bytes());
    assert_eq!(decode_record(&bad), Err(RecordError::Length));
}

#[test]
fn admitted_frames_become_durable_and_a_restart_rebuilds_the_index_from_the_segments() {
    let dir = tmp("rebuild");
    let ids: Vec<B256> = (1..=20).map(id).collect();
    {
        // Small segments so the frames span several.
        let (log, recovery) = FrameLog::open(&dir, small(4096, 3)).expect("open");
        assert_eq!(recovery, Recovery::default());
        for (i, frame) in ids.iter().enumerate() {
            assert_eq!(log.admit(*frame, vec![i as u8; 1000]).expect("admit"), Admitted::Queued);
        }
        assert_eq!(log.admit(ids[0], vec![0; 1000]).expect("again"), Admitted::Duplicate);
        wait_durable(&log, &ids);
        assert!(log.segments().len() > 2, "several segments: {:?}", log.segments());
        assert_eq!(log.read(&ids[7]), Some(vec![7u8; 1000]));
        log.close();
    }
    let (log, recovery) = FrameLog::open(&dir, small(4096, 3)).expect("reopen");
    assert_eq!(recovery.frames, 20);
    assert_eq!(recovery.cut_bytes, 0);
    for (i, frame) in ids.iter().enumerate() {
        assert_eq!(log.status(frame), FrameStatus::Durable);
        assert_eq!(log.read(frame), Some(vec![i as u8; 1000]), "frame {i}");
    }
    assert_eq!(log.status(&id(99)), FrameStatus::Missing);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A torn tail in the last segment (a short record, a half-written
/// header, a bad checksum, garbage) is cut at the first bad record; every
/// record before it survives, synced.
#[test]
fn a_torn_tail_is_cut_at_the_first_bad_record() {
    for damage in ["short-payload", "short-header", "bad-checksum", "garbage"] {
        let dir = tmp(&format!("torn-{damage}"));
        std::fs::create_dir_all(&dir).expect("dir");
        let mut seg1 = Vec::new();
        for n in 1..=3u8 {
            encode_record(&id(n), &[n; 300], &mut seg1);
        }
        let good_len = seg1.len() as u64;
        let mut fourth = Vec::new();
        encode_record(&id(4), &[4u8; 300], &mut fourth);
        match damage {
            "short-payload" => seg1.extend_from_slice(&fourth[..fourth.len() - 10]),
            "short-header" => seg1.extend_from_slice(&fourth[..20]),
            "bad-checksum" => {
                fourth[RECORD_HEADER + 1] ^= 0xff;
                seg1.extend_from_slice(&fourth);
            }
            _ => {
                seg1.extend_from_slice(&[0x55u8; 100]);
                seg1.extend_from_slice(&fourth);
            }
        }
        std::fs::write(segment_path(&dir, 1), &seg1).expect("seg 1");
        let (log, recovery) = FrameLog::open(&dir, FrameLogConfig::default()).expect("open");
        assert_eq!(recovery.frames, 3, "{damage}");
        assert_eq!(recovery.cut_bytes, seg1.len() as u64 - good_len, "{damage}");
        assert_eq!(std::fs::metadata(segment_path(&dir, 1)).expect("seg 1").len(), good_len, "{damage}: truncated");
        for n in 1..=3 {
            assert_eq!(log.status(&id(n)), FrameStatus::Durable, "{damage}");
        }
        assert_eq!(log.status(&id(4)), FrameStatus::Missing, "{damage}");
        // The run appends on a fresh segment after the cut, and a reopen
        // reads both.
        log.admit(id(6), vec![6; 50]).expect("admit");
        wait_durable(&log, &[id(6)]);
        log.close();
        let (log, recovery) = FrameLog::open(&dir, FrameLogConfig::default()).expect("reopen");
        assert_eq!(recovery.frames, 4, "{damage}");
        assert_eq!(recovery.cut_bytes, 0, "{damage}");
        assert_eq!(log.read(&id(6)), Some(vec![6; 50]));
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// A bad record in a segment that is not the last is damage, not a torn
/// tail: the start is refused and no segment is touched (a later segment
/// may hold frames that were synced and voted on).
#[test]
fn a_bad_record_before_the_last_segment_refuses_the_start_and_deletes_nothing() {
    let dir = tmp("midlog");
    std::fs::create_dir_all(&dir).expect("dir");
    let mut seg1 = Vec::new();
    encode_record(&id(1), &[1; 300], &mut seg1);
    let mut bad = Vec::new();
    encode_record(&id(2), &[2; 300], &mut bad);
    bad[RECORD_HEADER + 3] ^= 0xff;
    seg1.extend_from_slice(&bad);
    let mut seg2 = Vec::new();
    encode_record(&id(3), &[3; 300], &mut seg2);
    std::fs::write(segment_path(&dir, 1), &seg1).expect("seg 1");
    std::fs::write(segment_path(&dir, 2), &seg2).expect("seg 2");
    let err = FrameLog::open(&dir, FrameLogConfig::default()).expect_err("refused");
    assert!(matches!(err, FrameLogError::Corrupt { at, .. } if at == (RECORD_HEADER + 300) as u64), "{err}");
    assert_eq!(std::fs::read(segment_path(&dir, 1)).expect("seg 1"), seg1, "untouched");
    assert_eq!(std::fs::read(segment_path(&dir, 2)).expect("seg 2"), seg2, "not deleted");
    let _ = std::fs::remove_dir_all(&dir);
}

/// A power cut keeps of each file only what was synced. Records an earlier
/// run wrote and never synced (killed before its group sync) read back
/// whole from the page cache; `open` must sync them before they count as
/// durable, so after a power cut every frame a run counted durable is
/// still there.
#[test]
fn a_power_cut_after_a_restart_loses_no_frame_counted_durable() {
    let dir = tmp("powerloss");
    std::fs::create_dir_all(&dir).expect("dir");
    // Run 1 wrote three records and was killed before syncing them.
    let mut seg1 = Vec::new();
    for n in 1..=3u8 {
        encode_record(&id(n), &[n; 500], &mut seg1);
    }
    std::fs::write(segment_path(&dir, 1), &seg1).expect("unsynced write");
    // Run 2 recovers them and appends more, then the power goes.
    let (log, recovery) = FrameLog::open(&dir, FrameLogConfig::default()).expect("open");
    assert_eq!(recovery.frames, 3);
    log.admit(id(4), vec![4; 500]).expect("admit");
    wait_durable(&log, &[id(4)]);
    let durable: Vec<B256> = (1..=4).map(id).filter(|f| log.status(f) == FrameStatus::Durable).collect();
    assert_eq!(durable.len(), 4);
    log.close();
    std::thread::sleep(Duration::from_millis(20));
    let synced = SYNCED.lock().clone();
    for entry in std::fs::read_dir(&dir).expect("dir") {
        let path = entry.expect("entry").path();
        let kept = synced.iter().filter(|(p, _)| *p == path).map(|(_, len)| *len).max().unwrap_or(0);
        OpenOptions::new().write(true).open(&path).expect("file").set_len(kept).expect("cut to the synced length");
    }
    // Run 3: every frame run 2 counted durable survived the cut.
    let (log, _) = FrameLog::open(&dir, FrameLogConfig::default()).expect("reopen after the power cut");
    for frame in &durable {
        assert_eq!(log.status(frame), FrameStatus::Durable, "{frame} was counted durable before the cut");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// The gate: held while a frame is missing or not yet synced, ready once
/// every one is durable.
#[test]
fn the_gate_holds_until_every_named_frame_is_durable() {
    let dir = tmp("gate");
    let (log, _) = FrameLog::open(&dir, FrameLogConfig::default()).expect("open");
    let named = [id(1), id(2), id(3)];
    let check = log.check_and_pin(&named, 10);
    assert!(!check.ready());
    assert_eq!(check.missing, named.to_vec());
    log.admit(id(1), vec![1; 10]).expect("admit");
    log.admit(id(2), vec![2; 10]).expect("admit");
    wait_durable(&log, &[id(1), id(2)]);
    let check = log.check_and_pin(&named, 10);
    assert!(!check.ready());
    assert_eq!((check.durable, check.missing), (2, vec![id(3)]));
    log.admit(id(3), vec![3; 10]).expect("admit");
    wait_durable(&log, &[id(3)]);
    let check = log.check_and_pin(&named, 10);
    assert!(check.ready(), "{check:?}");
    assert_eq!(check.durable, 3);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A failed writer: nothing more becomes durable, the gate says so, and
/// admission refuses.
#[test]
fn a_failed_log_never_passes_the_gate() {
    let dir = tmp("failed");
    let (log, _) = FrameLog::open(&dir, FrameLogConfig::default()).expect("open");
    log.admit(id(1), vec![1; 10]).expect("admit");
    wait_durable(&log, &[id(1)]);
    log.fail_for_test();
    assert!(matches!(log.admit(id(2), vec![2; 10]), Err(FrameLogError::Failed)));
    let check = log.check_and_pin(&[id(1)], 1);
    assert!(check.failed && !check.ready(), "{check:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Pruning keeps the newest segments, never drops a segment holding a
/// frame a block named until that block is at or below the safe height
/// (final and persisted), never drops a segment inclusion has not passed
/// (frames no block has named yet), and keeps recovered segments until they
/// are repinned and passed, also after a restart with an empty journal.
#[test]
fn pruning_does_not_drop_a_named_frame_before_finality() {
    let dir = tmp("prune");
    let cfg = small(2048, 2);
    let (log, _) = FrameLog::open(&dir, cfg).expect("open");
    // 1.5 KB frames into 2 KB segments: one frame a segment (segments 1-6).
    let ids: Vec<B256> = (1..=6).map(id).collect();
    for frame in &ids {
        log.admit(*frame, vec![0x11; 1500]).expect("admit");
        wait_durable(&log, &[*frame]);
    }
    assert!(log.segments().len() >= 6, "{:?}", log.segments());
    let held = |log: &FrameLog, ids: &[B256]| ids.iter().filter(|f| log.status(f) == FrameStatus::Durable).count();
    // Block 50 names the oldest frame; block 40 the second.
    assert!(log.check_and_pin(&[ids[0]], 50).ready());
    assert!(log.check_and_pin(&[ids[1]], 40).ready());
    log.note_included(&[ids[0]]);
    log.note_included(&[ids[1]]);
    // Inclusion is at segment 2: nothing ahead of it, nor within two
    // segments behind it, goes, whatever the safe height.
    assert!(log.prune(1000).is_empty(), "frames not yet named are never dropped");
    assert_eq!(held(&log, &ids), 6);
    // Block 45 names frame 5 (segment 5): segments up to 3 are passed.
    assert!(log.check_and_pin(&[ids[4]], 45).ready());
    // A passed gate check alone does not move inclusion (N2: only a passed
    // root check does).
    assert_eq!(log.latest_named_for_test(), 2);
    log.note_included(&[ids[4]]);
    // Safe height 45: block 40's segment and the passed unnamed one go;
    // block 50's stays; segment 4 is too close to inclusion.
    assert!(!log.prune(45).is_empty());
    assert_eq!(log.status(&ids[0]), FrameStatus::Durable, "named by an unfinal block");
    assert_eq!(log.status(&ids[1]), FrameStatus::Missing, "named by a final block: pruned");
    assert_eq!(log.status(&ids[2]), FrameStatus::Missing, "unnamed and passed: pruned");
    assert_eq!(log.status(&ids[3]), FrameStatus::Durable, "unnamed, within two segments of inclusion");
    assert!(log.read(&ids[0]).is_some());
    log.prune(50);
    assert_eq!(log.status(&ids[0]), FrameStatus::Missing, "final and persisted at 50");
    log.close();

    // A restart with an empty journal (repinned at 0): nothing is passed
    // yet, so nothing recovered goes.
    let (log, recovery) = FrameLog::open(&dir, cfg).expect("reopen");
    assert!(recovery.frames > 0);
    let before = held(&log, &ids);
    log.repin_recovered(0);
    assert!(log.prune(u64::MAX - 1).is_empty(), "recovered segments are not prunable at once");
    assert_eq!(held(&log, &ids), before);
    log.close();

    // Another restart: recovered segments stay before their repin even
    // once inclusion has passed them; repinned at 60 they go at 60.
    let (log, _) = FrameLog::open(&dir, cfg).expect("reopen");
    let fresh: Vec<B256> = (100..103).map(id).collect();
    for frame in &fresh {
        log.admit(*frame, vec![0x22; 1500]).expect("admit");
        wait_durable(&log, &[*frame]);
    }
    assert!(log.check_and_pin(&[fresh[2]], 61).ready());
    log.note_included(&[fresh[2]]);
    log.prune(u64::MAX - 1);
    assert_eq!(held(&log, &ids), before, "not before the repin");
    log.repin_recovered(60);
    log.prune(59);
    assert_eq!(held(&log, &ids), before, "not at 59");
    log.prune(60);
    assert!(held(&log, &ids) < before, "at 60");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_knob_is_off_by_default_and_refused_where_it_must_be() {
    assert_eq!(parse_perf_l(None), Ok(false));
    assert_eq!(parse_perf_l(Some("0")), Ok(false));
    assert_eq!(parse_perf_l(Some("off")), Ok(false));
    assert_eq!(parse_perf_l(Some("1")), Ok(true));
    assert_eq!(parse_perf_l(Some("on")), Ok(true));
    for garbage in ["", "true", "ON", "2"] {
        assert!(parse_perf_l(Some(garbage)).is_err(), "{garbage:?}");
    }
    // Off: nothing refused.
    assert!(refuse_perf_l(false, true, Some(false), false, None).is_ok());
    // Profile 1.
    assert!(refuse_perf_l(true, true, None, false, Some("/d")).is_err());
    // AM35 off with L.
    let err = refuse_perf_l(true, false, Some(false), false, Some("/d")).expect_err("AM35 off");
    assert!(err.contains("N42_PERF_AM35"), "{err}");
    // No datadir.
    assert!(refuse_perf_l(true, false, Some(true), false, None).is_err());
    // The leg's shape.
    assert!(refuse_perf_l(true, false, Some(true), false, Some("/d")).is_ok());
    assert!(refuse_perf_l(true, false, Some(true), true, None).is_ok(), "an observer does not vote");
}

/// The backlog cap: with no gate passing, the log refuses pushed frames as
/// busy at `max_log_bytes` instead of growing or pruning unnamed frames;
/// a frame fetched because a block names it still goes in; pruning named,
/// passed segments makes room again.
#[test]
fn the_backlog_cap_refuses_pushed_frames_as_busy_and_prunes_nothing_unnamed() {
    let dir = tmp("cap");
    let cfg = FrameLogConfig { max_log_bytes: 4 * (RECORD_HEADER as u64 + 1000), ..small(2 * (RECORD_HEADER as u64 + 1000), 1) };
    let (log, _) = FrameLog::open(&dir, cfg).expect("open");
    let ids: Vec<B256> = (1..=4).map(id).collect();
    for frame in &ids {
        assert_eq!(log.admit(*frame, vec![7; 1000]).expect("under the cap"), Admitted::Queued);
    }
    wait_durable(&log, &ids);
    assert!(matches!(log.admit(id(9), vec![7; 1000]), Err(FrameLogError::Busy { .. })), "at the cap");
    assert_eq!(log.counters().busy_frames.load(Ordering::Relaxed), 1);
    assert_eq!(log.status(&id(9)), FrameStatus::Missing);
    // Nothing named, nothing passed: no prune makes room.
    assert!(log.prune(u64::MAX - 1).is_empty());
    assert_eq!(log.held_bytes(), 4 * (RECORD_HEADER as u64 + 1000));
    // A named fetch goes in past the cap.
    assert_eq!(log.admit_named(id(10), vec![7; 1000]).expect("named"), Admitted::Queued);
    wait_durable(&log, &[id(10)]);
    // Blocks name and pass frames 1, 2 and 10: the first segment goes and
    // the log admits again.
    assert!(log.check_and_pin(&[ids[0], ids[1], id(10)], 5).ready());
    log.note_included(&[ids[0], ids[1], id(10)]);
    assert!(!log.prune(5).is_empty());
    assert!(log.held_bytes() < cfg.max_log_bytes);
    assert_eq!(log.admit(id(9), vec![7; 1000]).expect("room again"), Admitted::Queued);
    let _ = std::fs::remove_dir_all(&dir);
}
