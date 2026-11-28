use safe_e2ee_core::e2ee_state_transaction::{
    production_receive_marker_record, stage_production_receive_commit_markers, E2eeStateRecord,
    E2eeStateRecordKey, E2eeStateRecordType, E2eeStateTransaction, InMemoryE2eeStateTransaction,
    TransactionalDecryptResult,
};

#[test]
fn phase3_record_key_derives_stable_aad() {
    let key = E2eeStateRecordKey::new(
        "@alice:example.org",
        "ALICE_PHONE",
        E2eeStateRecordType::RatchetState,
        "peer=BOB_PHONE|session=s1",
        1,
    );

    let aad = String::from_utf8(key.aad()).expect("AAD should be UTF-8 for inspection");

    assert!(aad.contains("user=@alice:example.org"));
    assert!(aad.contains("device=ALICE_PHONE"));
    assert!(aad.contains("type=ratchet-state"));
    assert!(aad.contains("scope=peer=BOB_PHONE|session=s1"));
    assert!(aad.contains("version=1"));
}

#[test]
fn phase3_memory_transaction_commits_staged_records() {
    let mut tx = InMemoryE2eeStateTransaction::new();
    let record = production_receive_marker_record(
        "@alice:example.org",
        "ALICE_PHONE",
        "BOB_PHONE",
        "session-1",
        E2eeStateRecordType::ReplayState,
    );

    tx.stage_record(record).unwrap();
    assert_eq!(tx.staged_records().len(), 1);
    assert_eq!(tx.committed_records().len(), 0);

    tx.commit().unwrap();

    assert!(tx.is_closed());
    assert_eq!(tx.staged_records().len(), 0);
    assert_eq!(tx.committed_records().len(), 1);
}

#[test]
fn phase3_memory_transaction_rollback_drops_staged_records() {
    let mut tx = InMemoryE2eeStateTransaction::new();
    let key = E2eeStateRecordKey::new(
        "@alice:example.org",
        "ALICE_PHONE",
        E2eeStateRecordType::TrustState,
        "trust-store",
        1,
    );

    tx.stage_record(E2eeStateRecord::new(key, b"redacted-state".to_vec()))
        .unwrap();
    assert_eq!(tx.staged_records().len(), 1);

    tx.rollback().unwrap();

    assert!(tx.is_closed());
    assert_eq!(tx.staged_records().len(), 0);
    assert_eq!(tx.committed_records().len(), 0);
}

#[test]
fn phase3_failing_commit_does_not_publish_staged_records() {
    let mut tx = InMemoryE2eeStateTransaction::new_failing_commit();

    stage_production_receive_commit_markers(
        &mut tx,
        "@alice:example.org",
        "ALICE_PHONE",
        "BOB_PHONE",
        "session-1",
    )
    .unwrap();

    assert_eq!(tx.staged_records().len(), 3);
    assert!(tx.commit().is_err());
    assert_eq!(tx.committed_records().len(), 0);
    assert_eq!(tx.staged_records().len(), 3);
}

#[test]
fn phase3_receive_commit_markers_stage_ratchet_replay_and_commit_marker() {
    let mut tx = InMemoryE2eeStateTransaction::new();

    stage_production_receive_commit_markers(
        &mut tx,
        "@alice:example.org",
        "ALICE_PHONE",
        "BOB_PHONE",
        "session-1",
    )
    .unwrap();

    let staged_types: Vec<E2eeStateRecordType> = tx
        .staged_records()
        .iter()
        .map(|record| record.key.record_type)
        .collect();

    assert_eq!(
        staged_types,
        vec![
            E2eeStateRecordType::RatchetState,
            E2eeStateRecordType::ReplayState,
            E2eeStateRecordType::ProductionReceiveCommitMarker,
        ]
    );
}

#[test]
fn phase3_transactional_decrypt_result_debug_redacts_plaintext() {
    let result = TransactionalDecryptResult::CommittedPlaintext(b"secret plaintext".to_vec());
    let debug = format!("{result:?}");

    assert!(debug.contains("CommittedPlaintext"));
    assert!(debug.contains("redacted plaintext bytes"));
    assert!(!debug.contains("secret plaintext"));
    assert!(result.is_committed_plaintext());
    assert!(!result.is_buffered());
    assert_eq!(result.plaintext(), Some(&b"secret plaintext"[..]));
}
