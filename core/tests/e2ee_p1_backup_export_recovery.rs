#![cfg(feature = "mlkem-pqcrypto")]

use anyhow::Result;
use safe_e2ee_core::{
    backup_envelope::{
        open_e2ee_backup_records, seal_e2ee_backup_records, BackupExportContext, BackupRecoveryKey,
    },
    e2ee_secret_store::{E2eeSecretRecord, E2eeSecretRecordKey, E2eeSecretRecordType},
};

const ALICE_USER_ID: &str = "@alice:example.org";
const ALICE_DEVICE_ID: &str = "ALICE_PHONE";

fn recovery_key(seed: u8) -> BackupRecoveryKey {
    BackupRecoveryKey::from_high_entropy_bytes(vec![seed; 32])
        .expect("test recovery key must be high entropy length")
}

fn backup_context(version: u64) -> BackupExportContext {
    BackupExportContext::new(
        ALICE_USER_ID,
        ALICE_DEVICE_ID,
        "backup-main",
        version,
        1_717_171_717,
    )
}

fn secret_record(record_id: &str, version: u64, secret: &[u8]) -> E2eeSecretRecord {
    let key = E2eeSecretRecordKey::new(
        ALICE_USER_ID,
        ALICE_DEVICE_ID,
        E2eeSecretRecordType::RoomChainKey,
        record_id,
        version,
    );

    E2eeSecretRecord::new(key, secret.to_vec())
}

#[test]
fn backup_roundtrip_preserves_typed_records_without_exposing_debug_secrets() -> Result<()> {
    let context = backup_context(1);
    let recovery = recovery_key(0xA1);
    let records = vec![
        secret_record("!room:example.org/session-a", 1, b"room-chain-key-secret"),
        secret_record("!room:example.org/session-b", 1, b"second-room-chain-key"),
    ];

    let envelope = seal_e2ee_backup_records(context.clone(), &recovery, &records)?;
    let debug = format!("{envelope:?}");

    assert!(debug.contains("ciphertext_len"));
    assert!(debug.contains("<encrypted>"));
    assert!(!debug.contains("room-chain-key-secret"));
    assert!(!debug.contains("second-room-chain-key"));

    let opened = open_e2ee_backup_records(&context, &recovery, &envelope.to_bytes()?)?;
    assert_eq!(opened, records);

    Ok(())
}

#[test]
fn backup_recovery_key_debug_is_redacted() -> Result<()> {
    let recovery = recovery_key(0xB2);
    let debug = format!("{recovery:?}");

    assert!(debug.contains("<redacted>"));
    assert!(!debug.contains("178")); // decimal form of 0xB2 should not appear as key bytes

    Ok(())
}

#[test]
fn backup_open_rejects_wrong_recovery_key() -> Result<()> {
    let context = backup_context(1);
    let correct = recovery_key(0x11);
    let wrong = recovery_key(0x22);
    let records = vec![secret_record("ratchet-state", 1, b"ratchet-secret")];

    let envelope = seal_e2ee_backup_records(context.clone(), &correct, &records)?;

    assert!(open_e2ee_backup_records(&context, &wrong, &envelope.to_bytes()?).is_err());

    Ok(())
}

#[test]
fn backup_open_rejects_wrong_expected_context() -> Result<()> {
    let context = backup_context(1);
    let wrong_context = BackupExportContext::new(
        ALICE_USER_ID,
        ALICE_DEVICE_ID,
        "backup-main",
        2,
        1_717_171_717,
    );
    let recovery = recovery_key(0x33);
    let records = vec![secret_record("trust-store", 1, b"trust-store-secret")];

    let envelope = seal_e2ee_backup_records(context, &recovery, &records)?;

    assert!(open_e2ee_backup_records(&wrong_context, &recovery, &envelope.to_bytes()?).is_err());

    Ok(())
}

#[test]
fn backup_open_rejects_tampered_ciphertext() -> Result<()> {
    let context = backup_context(1);
    let recovery = recovery_key(0x44);
    let records = vec![secret_record("replay-log", 1, b"replay-secret")];

    let mut envelope = seal_e2ee_backup_records(context.clone(), &recovery, &records)?;
    assert!(!envelope.ciphertext.is_empty());
    envelope.ciphertext[0] ^= 0x55;

    assert!(open_e2ee_backup_records(&context, &recovery, &envelope.to_bytes()?).is_err());

    Ok(())
}

#[test]
fn backup_open_rejects_tampered_public_header_aad() -> Result<()> {
    let context = backup_context(1);
    let recovery = recovery_key(0x55);
    let records = vec![secret_record("device-list", 1, b"device-list-secret")];

    let mut envelope = seal_e2ee_backup_records(context.clone(), &recovery, &records)?;
    envelope.header.context.backup_id = "backup-main-tampered".to_owned();

    assert!(
        open_e2ee_backup_records(&envelope.header.context, &recovery, &envelope.to_bytes()?)
            .is_err()
    );

    Ok(())
}

#[test]
fn backup_seal_rejects_records_from_other_owner_or_device() -> Result<()> {
    let context = backup_context(1);
    let recovery = recovery_key(0x66);

    let wrong_owner_key = E2eeSecretRecordKey::new(
        "@mallory:example.org",
        ALICE_DEVICE_ID,
        E2eeSecretRecordType::RoomChainKey,
        "cross-owner-record",
        1,
    );
    let wrong_device_key = E2eeSecretRecordKey::new(
        ALICE_USER_ID,
        "ALICE_LAPTOP",
        E2eeSecretRecordType::RoomChainKey,
        "cross-device-record",
        1,
    );

    assert!(seal_e2ee_backup_records(
        context.clone(),
        &recovery,
        &[E2eeSecretRecord::new(wrong_owner_key, b"secret".to_vec())],
    )
    .is_err());

    assert!(seal_e2ee_backup_records(
        context,
        &recovery,
        &[E2eeSecretRecord::new(wrong_device_key, b"secret".to_vec())],
    )
    .is_err());

    Ok(())
}

#[test]
fn malformed_backup_envelope_bytes_are_rejected() -> Result<()> {
    let context = backup_context(1);
    let recovery = recovery_key(0x77);

    for malformed in [
        Vec::new(),
        b"MPQBACKUP".to_vec(),
        b"not-a-backup-envelope".to_vec(),
        vec![0xFF; 128],
    ] {
        assert!(open_e2ee_backup_records(&context, &recovery, &malformed).is_err());
    }

    Ok(())
}
