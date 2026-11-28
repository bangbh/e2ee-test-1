use std::collections::HashMap;
use std::sync::Mutex;

use anyhow::{anyhow, bail, Result};
use safe_e2ee_core::e2ee_secret_store::{
    E2eeSecretRecord, E2eeSecretRecordKey, E2eeSecretRecordType, E2eeSecretStore, SecretBytes,
};
use zeroize::Zeroizing;

#[derive(Clone)]
struct StoredValue {
    plaintext: Vec<u8>,
    aad: Vec<u8>,
}

#[derive(Default)]
struct AadBindingStore {
    records: Mutex<HashMap<(String, String), StoredValue>>,
}

impl E2eeSecretStore for AadBindingStore {
    fn put_secret(&self, namespace: &str, key: &str, plaintext: &[u8], aad: &[u8]) -> Result<()> {
        self.records
            .lock()
            .map_err(|_| anyhow!("lock poisoned"))?
            .insert(
                (namespace.to_owned(), key.to_owned()),
                StoredValue {
                    plaintext: plaintext.to_vec(),
                    aad: aad.to_vec(),
                },
            );

        Ok(())
    }

    fn get_secret(&self, namespace: &str, key: &str, aad: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let records = self.records.lock().map_err(|_| anyhow!("lock poisoned"))?;
        let value = records
            .get(&(namespace.to_owned(), key.to_owned()))
            .ok_or_else(|| anyhow!("secret not found"))?;

        if value.aad != aad {
            bail!("AAD mismatch");
        }

        Ok(Zeroizing::new(value.plaintext.clone()))
    }

    fn delete_secret(&self, namespace: &str, key: &str) -> Result<()> {
        self.records
            .lock()
            .map_err(|_| anyhow!("lock poisoned"))?
            .remove(&(namespace.to_owned(), key.to_owned()));

        Ok(())
    }
}

fn record(version: u64, secret: &[u8]) -> E2eeSecretRecord {
    E2eeSecretRecord::new(
        E2eeSecretRecordKey::new(
            "@alice:example.org",
            "ALICE_PHONE",
            E2eeSecretRecordType::RatchetState,
            "alice-bob-ratchet",
            version,
        ),
        secret.to_vec(),
    )
}

#[test]
fn secret_bytes_and_records_redact_debug_output() {
    let secret = SecretBytes::new(b"super-secret-room-key".to_vec());
    let debug_secret = format!("{secret:?}");

    assert!(debug_secret.contains("<redacted>"));
    assert!(!debug_secret.contains("super-secret-room-key"));

    let record = record(1, b"ratchet-state-secret");
    let debug_record = format!("{record:?}");

    assert!(debug_record.contains("SecretBytes"));
    assert!(debug_record.contains("<redacted>"));
    assert!(!debug_record.contains("ratchet-state-secret"));
}

#[test]
fn typed_secret_store_binds_aad_to_version_user_device_type_and_record_id() -> Result<()> {
    let store = AadBindingStore::default();
    let v1 = record(1, b"ratchet-state-v1");
    let v2_key = E2eeSecretRecordKey::new(
        "@alice:example.org",
        "ALICE_PHONE",
        E2eeSecretRecordType::RatchetState,
        "alice-bob-ratchet",
        2,
    );

    store.put_record(&v1)?;

    assert_eq!(store.get_record(&v1.key)?.as_slice(), b"ratchet-state-v1");
    assert!(store.get_record(&v2_key).is_err());

    Ok(())
}

#[test]
fn typed_secret_store_binds_namespace_to_owner_device() -> Result<()> {
    let store = AadBindingStore::default();
    let v1 = record(1, b"ratchet-state-v1");
    let wrong_device_key = E2eeSecretRecordKey::new(
        "@alice:example.org",
        "ALICE_LAPTOP",
        E2eeSecretRecordType::RatchetState,
        "alice-bob-ratchet",
        1,
    );

    store.put_record(&v1)?;

    assert!(store.get_record(&wrong_device_key).is_err());

    Ok(())
}

#[test]
fn default_compare_and_swap_fails_closed_until_backend_implements_versioning() -> Result<()> {
    let store = AadBindingStore::default();
    let next = record(2, b"ratchet-state-v2");

    assert!(store.compare_and_swap_record(1, &next).is_err());

    Ok(())
}

#[test]
fn delete_record_removes_only_exact_namespace_and_storage_key() -> Result<()> {
    let store = AadBindingStore::default();
    let v1 = record(1, b"ratchet-state-v1");
    let key = v1.key.clone();

    store.put_record(&v1)?;
    store.delete_record(&key)?;

    assert!(store.get_record(&key).is_err());

    Ok(())
}
