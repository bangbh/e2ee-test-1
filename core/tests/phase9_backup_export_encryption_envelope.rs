// Phase 9 integration tests for the client-side E2EE backup/export envelope.
//
// SERVER: may store and return opaque backup envelope bytes. It must not see
// plaintext secret records or the recovery key.
// CLIENT E2EE: encrypts typed E2EE secret records, binds the backup to
// user/device/backup id/version/schema AAD, and rejects wrong context, wrong
// recovery key, tampering, or cross-owner records.

use safe_e2ee_core::backup_envelope::{
    backup_envelope_aad, open_e2ee_backup_records, seal_e2ee_backup_records, BackupExportContext,
    BackupExportEnvelope, BackupRecoveryKey,
};
use safe_e2ee_core::e2ee_secret_store::{
    E2eeSecretRecord, E2eeSecretRecordKey, E2eeSecretRecordType,
};
use safe_e2ee_core::production::ProductionE2eeContext;

fn alice_context() -> BackupExportContext {
    BackupExportContext::new(
        "@alice:example.org",
        "ALICE_PHONE",
        "alice-local-backup-1",
        42,
        1_780_000_000,
    )
}

fn recovery_key(byte: u8) -> BackupRecoveryKey {
    BackupRecoveryKey::from_high_entropy_bytes(vec![byte; 32]).unwrap()
}

fn alice_records() -> Vec<E2eeSecretRecord> {
    vec![
        E2eeSecretRecord::new(
            E2eeSecretRecordKey::new(
                "@alice:example.org",
                "ALICE_PHONE",
                E2eeSecretRecordType::Ed25519IdentitySecret,
                "identity/ed25519/main",
                1,
            ),
            b"alice-ed25519-private-key-material".as_slice(),
        ),
        E2eeSecretRecord::new(
            E2eeSecretRecordKey::new(
                "@alice:example.org",
                "ALICE_PHONE",
                E2eeSecretRecordType::RatchetState,
                "session/@bob:example.org/BOB_PHONE/session-1",
                9,
            ),
            b"alice-bob-ratchet-state".as_slice(),
        ),
        E2eeSecretRecord::new(
            E2eeSecretRecordKey::new(
                "@alice:example.org",
                "ALICE_PHONE",
                E2eeSecretRecordType::RoomMessageKey,
                "room/!safe:example.org/session-7",
                3,
            ),
            b"room-message-key".as_slice(),
        ),
    ]
}

#[test]
fn phase9_client_encrypts_backup_and_restores_records() {
    // CLIENT E2EE: encrypt local secret records before any server/cloud upload.
    let context = alice_context();
    let key = recovery_key(7);
    let records = alice_records();

    let envelope = seal_e2ee_backup_records(context.clone(), &key, &records).unwrap();
    let envelope_bytes = envelope.to_bytes().unwrap();

    // SERVER: stores only opaque bytes. It cannot decrypt or inspect records.
    assert!(!String::from_utf8_lossy(&envelope_bytes).contains("alice-bob-ratchet-state"));
    assert!(!String::from_utf8_lossy(&envelope_bytes).contains("room-message-key"));

    // CLIENT E2EE: restore requires the same expected context and recovery key.
    let restored = open_e2ee_backup_records(&context, &key, &envelope_bytes).unwrap();
    assert_eq!(restored, records);
}

#[test]
fn phase9_production_wrapper_roundtrips_backup_records() {
    let context = alice_context();
    let key = recovery_key(9);
    let records = alice_records();
    let e2ee = ProductionE2eeContext::new();

    let envelope = e2ee
        .seal_backup_records(context.clone(), &key, &records)
        .unwrap()
        .to_bytes()
        .unwrap();
    let restored = e2ee.open_backup_records(&context, &key, &envelope).unwrap();

    assert_eq!(restored, records);
}

#[test]
fn phase9_wrong_recovery_key_is_rejected() {
    let context = alice_context();
    let envelope = seal_e2ee_backup_records(context.clone(), &recovery_key(7), &alice_records())
        .unwrap()
        .to_bytes()
        .unwrap();

    assert!(open_e2ee_backup_records(&context, &recovery_key(8), &envelope).is_err());
}

#[test]
fn phase9_wrong_user_device_context_is_rejected() {
    let context = alice_context();
    let wrong_context = BackupExportContext::new(
        "@bob:example.org",
        "BOB_PHONE",
        "alice-local-backup-1",
        42,
        1_780_000_000,
    );
    let key = recovery_key(7);
    let envelope = seal_e2ee_backup_records(context, &key, &alice_records())
        .unwrap()
        .to_bytes()
        .unwrap();

    assert!(open_e2ee_backup_records(&wrong_context, &key, &envelope).is_err());
}

#[test]
fn phase9_wrong_backup_version_is_rejected() {
    let context = alice_context();
    let wrong_context = BackupExportContext::new(
        "@alice:example.org",
        "ALICE_PHONE",
        "alice-local-backup-1",
        41,
        1_780_000_000,
    );
    let key = recovery_key(7);
    let envelope = seal_e2ee_backup_records(context, &key, &alice_records())
        .unwrap()
        .to_bytes()
        .unwrap();

    assert!(open_e2ee_backup_records(&wrong_context, &key, &envelope).is_err());
}

#[test]
fn phase9_tampered_backup_envelope_is_rejected() {
    let context = alice_context();
    let key = recovery_key(7);
    let mut envelope = seal_e2ee_backup_records(context.clone(), &key, &alice_records())
        .unwrap()
        .to_bytes()
        .unwrap();

    let last = envelope.last_mut().unwrap();
    *last ^= 0x55;

    assert!(open_e2ee_backup_records(&context, &key, &envelope).is_err());
}

#[test]
fn phase9_records_from_other_user_or_device_are_rejected_before_encrypt() {
    let mut records = alice_records();
    records.push(E2eeSecretRecord::new(
        E2eeSecretRecordKey::new(
            "@mallory:example.org",
            "MALLORY_PHONE",
            E2eeSecretRecordType::RoomMessageKey,
            "room/!safe:example.org/session-7",
            1,
        ),
        b"mallory-secret".as_slice(),
    ));

    assert!(seal_e2ee_backup_records(alice_context(), &recovery_key(7), &records).is_err());
}

#[test]
fn phase9_recovery_key_must_be_high_entropy_length() {
    assert!(BackupRecoveryKey::from_high_entropy_bytes(vec![1u8; 31]).is_err());
    assert!(BackupRecoveryKey::from_high_entropy_bytes(vec![1u8; 32]).is_ok());
}

#[test]
fn phase9_public_header_aad_is_bound_to_nonce_and_context() {
    let context = alice_context();
    let key = recovery_key(7);
    let envelope = seal_e2ee_backup_records(context.clone(), &key, &alice_records()).unwrap();
    let aad_1 = backup_envelope_aad(&envelope.header).unwrap();

    let mut parsed = BackupExportEnvelope::from_bytes(&envelope.to_bytes().unwrap()).unwrap();
    parsed.header.context.backup_version += 1;
    let aad_2 = backup_envelope_aad(&parsed.header).unwrap();

    assert_ne!(aad_1, aad_2);
}
