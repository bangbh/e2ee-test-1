//! Generated regression tests: backup envelope and typed secret-store contract.
//!
//! Goal:
//! - Ensure backup parser rejects malformed/trailing data.
//! - Ensure typed secret records bind owner/device/type/id/version into namespace/key/AAD.
//! - Ensure rollback-aware compare-and-swap fails closed by default.

use std::collections::HashMap;
use std::sync::Mutex;

type SecretStoreKey = (String, String);
type SecretStoreValue = (Vec<u8>, Vec<u8>);
use anyhow::{anyhow, bail, Result};
use safe_e2ee_core::backup_envelope::{
    open_e2ee_backup_records, seal_e2ee_backup_records, BackupExportContext, BackupExportEnvelope,
    BackupRecoveryKey,
};
use safe_e2ee_core::e2ee_secret_store::{
    E2eeSecretRecord, E2eeSecretRecordKey, E2eeSecretRecordType, E2eeSecretStore,
};
use zeroize::Zeroizing;

#[derive(Default)]
struct AadCheckingStore {
    records: Mutex<HashMap<SecretStoreKey, SecretStoreValue>>,
}

impl E2eeSecretStore for AadCheckingStore {
    fn put_secret(&self, namespace: &str, key: &str, plaintext: &[u8], aad: &[u8]) -> Result<()> {
        self.records
            .lock()
            .map_err(|_| anyhow!("poisoned"))?
            .insert(
                (namespace.to_owned(), key.to_owned()),
                (plaintext.to_vec(), aad.to_vec()),
            );
        Ok(())
    }

    fn get_secret(&self, namespace: &str, key: &str, aad: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let records = self.records.lock().map_err(|_| anyhow!("poisoned"))?;
        let (plaintext, stored_aad) = records
            .get(&(namespace.to_owned(), key.to_owned()))
            .ok_or_else(|| anyhow!("missing secret"))?;
        if stored_aad != aad {
            bail!("AAD mismatch");
        }
        Ok(Zeroizing::new(plaintext.clone()))
    }

    fn delete_secret(&self, namespace: &str, key: &str) -> Result<()> {
        self.records
            .lock()
            .map_err(|_| anyhow!("poisoned"))?
            .remove(&(namespace.to_owned(), key.to_owned()));
        Ok(())
    }
}

fn context() -> BackupExportContext {
    BackupExportContext::new(
        "@alice:example.org",
        "ALICE_PHONE",
        "generated-backup",
        1,
        1_780_000_000,
    )
}

fn recovery_key(byte: u8) -> BackupRecoveryKey {
    BackupRecoveryKey::from_high_entropy_bytes(vec![byte; 32]).unwrap()
}

fn records() -> Vec<E2eeSecretRecord> {
    vec![
        E2eeSecretRecord::new(
            E2eeSecretRecordKey::new(
                "@alice:example.org",
                "ALICE_PHONE",
                E2eeSecretRecordType::RatchetState,
                "session/@bob:example.org/BOB_PHONE/1",
                1,
            ),
            b"ratchet-state".as_slice(),
        ),
        E2eeSecretRecord::new(
            E2eeSecretRecordKey::new(
                "@alice:example.org",
                "ALICE_PHONE",
                E2eeSecretRecordType::RoomMessageKey,
                "!room:example.org/session/1",
                2,
            ),
            b"room-message-key".as_slice(),
        ),
    ]
}

#[test]
fn generated_backup_envelope_rejects_trailing_truncated_and_bad_magic() -> Result<()> {
    let envelope = seal_e2ee_backup_records(context(), &recovery_key(7), &records())?;
    let bytes = envelope.to_bytes()?;

    let mut trailing = bytes.clone();
    trailing.push(0x42);
    assert!(BackupExportEnvelope::from_bytes(&trailing).is_err());

    for len in 0..bytes.len() {
        assert!(
            BackupExportEnvelope::from_bytes(&bytes[..len]).is_err(),
            "truncated backup envelope length {len} parsed"
        );
    }

    let mut bad_magic = bytes.clone();
    bad_magic[0] ^= 0x55;
    assert!(BackupExportEnvelope::from_bytes(&bad_magic).is_err());

    Ok(())
}

#[test]
fn generated_backup_restore_rejects_context_drift_even_when_key_is_correct() -> Result<()> {
    let ctx = context();
    let key = recovery_key(7);
    let envelope = seal_e2ee_backup_records(ctx.clone(), &key, &records())?.to_bytes()?;

    let wrong_backup_id = BackupExportContext::new(
        "@alice:example.org",
        "ALICE_PHONE",
        "other-backup-id",
        1,
        1_780_000_000,
    );
    assert!(open_e2ee_backup_records(&wrong_backup_id, &key, &envelope).is_err());

    let wrong_created_at = BackupExportContext::new(
        "@alice:example.org",
        "ALICE_PHONE",
        "generated-backup",
        1,
        1_780_000_001,
    );
    assert!(open_e2ee_backup_records(&wrong_created_at, &key, &envelope).is_err());

    Ok(())
}

#[test]
fn generated_typed_secret_store_binds_version_into_aad_and_deletes_records() -> Result<()> {
    let store = AadCheckingStore::default();
    let key_v1 = E2eeSecretRecordKey::new(
        "@alice:example.org",
        "ALICE_PHONE",
        E2eeSecretRecordType::ReplayState,
        "bob/BOB_PHONE/session-1",
        1,
    );
    let key_v2 = E2eeSecretRecordKey::new(
        "@alice:example.org",
        "ALICE_PHONE",
        E2eeSecretRecordType::ReplayState,
        "bob/BOB_PHONE/session-1",
        2,
    );
    let record = E2eeSecretRecord::new(key_v1.clone(), b"seen-message-indexes".as_slice());

    store.put_record(&record)?;
    assert_eq!(
        store.get_record(&key_v1)?.as_slice(),
        b"seen-message-indexes"
    );

    // Same storage namespace/key but different version changes AAD and must fail.
    assert_eq!(key_v1.namespace(), key_v2.namespace());
    assert_eq!(key_v1.storage_key(), key_v2.storage_key());
    assert_ne!(key_v1.aad(), key_v2.aad());
    assert!(store.get_record(&key_v2).is_err());

    store.delete_record(&key_v1)?;
    assert!(store.get_record(&key_v1).is_err());

    Ok(())
}

#[test]
fn generated_secret_store_compare_and_swap_default_fails_closed() {
    let store = AadCheckingStore::default();
    let key = E2eeSecretRecordKey::new(
        "@alice:example.org",
        "ALICE_PHONE",
        E2eeSecretRecordType::RatchetState,
        "session-1",
        2,
    );
    let record = E2eeSecretRecord::new(key, b"new-ratchet-state".as_slice());

    // Production stores that claim rollback protection should override CAS.
    // The trait default must not silently pretend rollback safety exists.
    assert!(store.compare_and_swap_record(1, &record).is_err());
}
