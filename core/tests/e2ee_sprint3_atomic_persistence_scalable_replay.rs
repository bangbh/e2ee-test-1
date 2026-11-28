use std::{
    fs,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use safe_e2ee_core::{
    e2ee_state_transaction::{
        stage_production_receive_state_batch, verify_production_receive_state_batch,
        AtomicFileE2eeStateStore, E2eeStateRecord, E2eeStateRecordKey, E2eeStateRecordType,
        E2eeStateTransaction,
    },
    replay_protection::ReplayProtectionState,
};

fn unique_test_dir(prefix: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system time should be after UNIX_EPOCH")
        .as_nanos();

    std::env::temp_dir().join(format!("safe-e2ee-{prefix}-{}-{nanos}", std::process::id()))
}

fn replay_segment_files(path: &Path) -> Vec<PathBuf> {
    let mut segment_dir_name = path.as_os_str().to_owned();
    segment_dir_name.push(".segments");
    let segment_dir = PathBuf::from(segment_dir_name);

    if !segment_dir.exists() {
        return Vec::new();
    }

    let mut paths: Vec<PathBuf> = fs::read_dir(segment_dir)
        .expect("segment directory should be readable")
        .map(|entry| entry.expect("segment entry should be readable").path())
        .filter(|path| path.extension().and_then(|value| value.to_str()) == Some("rpl"))
        .collect();
    paths.sort();
    paths
}

fn state_record(record_type: E2eeStateRecordType, version: u64, value: &[u8]) -> E2eeStateRecord {
    let key = E2eeStateRecordKey::new(
        "@alice:example.org",
        "ALICE_DEVICE",
        record_type,
        "peer=BOB_DEVICE|session=session-1",
        version,
    );

    E2eeStateRecord::new(key, value.to_vec())
}

#[test]
fn sprint3_replay_transactions_write_only_deltas_and_compact_safely() {
    let root = unique_test_dir("replay-scale");
    let replay_path = root.join("replay_seen.log");
    let mut replay = ReplayProtectionState::load_from_path("@alice:example.org", &replay_path)
        .expect("replay state should load");

    for index in 0..32u32 {
        let envelope = format!("initial-envelope-{index}");
        let mut tx = replay.begin_transaction();
        tx.stage_initial_hybrid_setup("BOB_DEVICE", envelope.as_bytes())
            .expect("fresh replay key should stage");
        assert_eq!(tx.staged_key_count(), 1);
        tx.commit().expect("replay delta should commit");
    }

    assert_eq!(replay.entry_count(), 32);
    assert_eq!(replay.segment_count(), 32);
    assert_eq!(replay_segment_files(&replay_path).len(), 32);

    let mut reloaded = ReplayProtectionState::load_from_path("@alice:example.org", &replay_path)
        .expect("segmented replay journal should reload");
    assert_eq!(reloaded.entry_count(), 32);
    assert_eq!(reloaded.segment_count(), 32);
    assert!(reloaded
        .reject_if_seen_initial_hybrid_setup("BOB_DEVICE", b"initial-envelope-0")
        .is_err());
    assert!(reloaded
        .reject_if_seen_initial_hybrid_setup("BOB_DEVICE", b"initial-envelope-31")
        .is_err());

    let report = reloaded
        .compact()
        .expect("replay compaction should succeed");
    assert_eq!(report.entry_count, 32);
    assert_eq!(report.removed_segments, 32);
    assert_eq!(reloaded.segment_count(), 1);
    assert_eq!(replay_segment_files(&replay_path).len(), 1);

    let compacted = ReplayProtectionState::load_from_path("@alice:example.org", &replay_path)
        .expect("compacted replay snapshot should reload");
    assert_eq!(compacted.entry_count(), 32);
    assert_eq!(compacted.segment_count(), 1);
    assert!(compacted
        .reject_if_seen_initial_hybrid_setup("BOB_DEVICE", b"initial-envelope-17")
        .is_err());

    let _ = fs::remove_dir_all(root);
}

#[test]
fn sprint3_stale_replay_writer_rechecks_disk_under_commit_lock() {
    let root = unique_test_dir("replay-concurrency");
    let replay_path = root.join("replay_seen.log");
    let mut writer_a = ReplayProtectionState::load_from_path("@alice:example.org", &replay_path)
        .expect("writer A should load");
    let mut writer_b = ReplayProtectionState::load_from_path("@alice:example.org", &replay_path)
        .expect("writer B should load");

    writer_a
        .record_initial_hybrid_setup("BOB_DEVICE", b"same-envelope")
        .expect("first writer should commit");

    let duplicate = writer_b.record_initial_hybrid_setup("BOB_DEVICE", b"same-envelope");
    assert!(
        duplicate.is_err(),
        "stale writer must not overwrite replay history"
    );

    let reloaded = ReplayProtectionState::load_from_path("@alice:example.org", &replay_path)
        .expect("replay state should reload");
    assert_eq!(reloaded.entry_count(), 1);

    let _ = fs::remove_dir_all(root);
}

#[test]
fn sprint3_corrupt_replay_segment_fails_closed() {
    let root = unique_test_dir("replay-corrupt");
    let replay_path = root.join("replay_seen.log");
    let mut replay = ReplayProtectionState::load_from_path("@alice:example.org", &replay_path)
        .expect("replay state should load");

    replay
        .record_initial_hybrid_setup("BOB_DEVICE", b"authenticated-envelope")
        .expect("replay entry should commit");

    let segment = replay_segment_files(&replay_path)
        .into_iter()
        .next()
        .expect("one replay segment should exist");
    let mut bytes = fs::read(&segment).expect("segment should be readable");
    let last = bytes.last_mut().expect("segment should not be empty");
    *last ^= 0x01;
    fs::write(&segment, bytes).expect("segment tamper should be written");

    assert!(
        ReplayProtectionState::load_from_path("@alice:example.org", &replay_path).is_err(),
        "corrupt replay journal must fail closed"
    );

    let _ = fs::remove_dir_all(root);
}

#[test]
fn sprint3_atomic_state_batch_publishes_ratchet_and_replay_together() {
    let root = unique_test_dir("atomic-state");
    let store = AtomicFileE2eeStateStore::open(&root).expect("state store should open");
    let mut tx = store.begin_transaction();

    stage_production_receive_state_batch(
        &mut tx,
        "@alice:example.org",
        "ALICE_DEVICE",
        "BOB_DEVICE",
        "session-1",
        7,
        b"encrypted-ratchet-state-v7".to_vec(),
        b"encrypted-replay-state-v7".to_vec(),
    )
    .expect("ratchet, replay and marker records should stage atomically");
    assert_eq!(tx.staged_record_count(), 3);

    tx.commit().expect("atomic state transaction should commit");
    assert!(tx.is_closed());
    assert_eq!(store.committed_transaction_count().unwrap(), 1);

    let batches = store
        .load_committed_batches()
        .expect("committed state batches should load");
    assert_eq!(batches.len(), 1);
    assert_eq!(batches[0].records.len(), 3);
    verify_production_receive_state_batch(&batches[0].records)
        .expect("ratchet/replay batch digest binding should verify");
    let mut tampered_records = batches[0].records.clone();
    let replay_record = tampered_records
        .iter_mut()
        .find(|record| record.key.record_type == E2eeStateRecordType::ReplayState)
        .expect("replay record should exist");
    replay_record.value[0] ^= 0x01;
    assert!(verify_production_receive_state_batch(&tampered_records).is_err());
    assert_eq!(
        batches[0].records[0].key.record_type,
        E2eeStateRecordType::RatchetState
    );
    assert_eq!(
        batches[0].records[1].key.record_type,
        E2eeStateRecordType::ReplayState
    );

    let temporary_files: Vec<PathBuf> = fs::read_dir(store.journal_directory())
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().and_then(|value| value.to_str()) == Some("tmp"))
        .collect();
    assert!(temporary_files.is_empty());

    let _ = fs::remove_dir_all(root);
}

#[test]
fn sprint3_atomic_state_rollback_publishes_nothing() {
    let root = unique_test_dir("atomic-rollback");
    let store = AtomicFileE2eeStateStore::open(&root).expect("state store should open");
    let mut tx = store.begin_transaction();

    tx.stage_record(state_record(
        E2eeStateRecordType::RatchetState,
        1,
        b"must-not-publish",
    ))
    .unwrap();
    tx.rollback().expect("rollback should succeed");

    assert_eq!(store.committed_transaction_count().unwrap(), 0);
    assert!(store.load_committed_records().unwrap().is_empty());

    let _ = fs::remove_dir_all(root);
}

#[test]
fn sprint3_corrupt_atomic_state_batch_fails_closed() {
    let root = unique_test_dir("atomic-corrupt");
    let store = AtomicFileE2eeStateStore::open(&root).expect("state store should open");
    let mut tx = store.begin_transaction();
    tx.stage_record(state_record(
        E2eeStateRecordType::RatchetState,
        1,
        b"encrypted-state",
    ))
    .unwrap();
    tx.commit().unwrap();

    let batch_path = fs::read_dir(store.journal_directory())
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| path.extension().and_then(|value| value.to_str()) == Some("e2eetx"))
        .expect("published batch should exist");
    let mut bytes = fs::read(&batch_path).unwrap();
    bytes.truncate(bytes.len() - 1);
    fs::write(&batch_path, bytes).unwrap();

    assert!(
        store.load_committed_batches().is_err(),
        "truncated published state must fail closed"
    );

    let _ = fs::remove_dir_all(root);
}
