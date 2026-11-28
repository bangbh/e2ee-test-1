#![cfg(feature = "mlkem-pqcrypto")]

use std::collections::HashMap;
use std::sync::Mutex;

use anyhow::{anyhow, bail, Result};
use safe_e2ee_core::anti_rollback::{AntiRollbackDomain, InMemoryMonotonicVersionStore};
use safe_e2ee_core::e2ee_rollback_store::{
    decode_anti_rollback_marker, encode_anti_rollback_marker, load_rollback_protected_state,
    save_initial_rollback_protected_state, RollbackProtectedStateId,
};
use safe_e2ee_core::e2ee_secret_store::{
    E2eeSecretRecordKey, E2eeSecretRecordType, E2eeSecretStore, SecretBytes,
};
use zeroize::Zeroizing;

#[derive(Clone, Debug)]
struct StoredValue {
    plaintext: Vec<u8>,
    aad: Vec<u8>,
}

#[derive(Default)]
struct SnapshotSecretStore {
    records: Mutex<HashMap<(String, String), StoredValue>>,
}

impl SnapshotSecretStore {
    fn overwrite_record_plaintext(
        &self,
        key: &E2eeSecretRecordKey,
        plaintext: impl Into<Vec<u8>>,
    ) -> Result<()> {
        let mut records = self.records.lock().map_err(|_| anyhow!("lock poisoned"))?;
        let stored = records
            .get_mut(&(key.namespace(), key.storage_key()))
            .ok_or_else(|| anyhow!("secret not found"))?;
        stored.plaintext = plaintext.into();
        Ok(())
    }
}

impl E2eeSecretStore for SnapshotSecretStore {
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

fn replay_state_id() -> RollbackProtectedStateId {
    RollbackProtectedStateId::new(
        "@alice:example.org",
        "ALICE_PHONE",
        E2eeSecretRecordType::ReplayState,
        "room-key-replay-state",
        AntiRollbackDomain::ReplayState,
        "room-key-replay-state",
    )
}

#[test]
fn encoded_marker_round_trips_state_digest() -> Result<()> {
    let secret_store = SnapshotSecretStore::default();
    let mut monotonic = InMemoryMonotonicVersionStore::new();
    let id = replay_state_id();

    let marker = save_initial_rollback_protected_state(
        &secret_store,
        &mut monotonic,
        &id,
        SecretBytes::new(b"replay-state-v1".to_vec()),
    )?;
    assert!(marker.state_digest().is_some());

    let encoded = encode_anti_rollback_marker(&marker);
    let decoded = decode_anti_rollback_marker(&id.anti_rollback_scope(), &encoded)?;

    assert_eq!(decoded.generation(), marker.generation());
    assert_eq!(decoded.state_digest(), marker.state_digest());

    Ok(())
}

#[test]
fn load_rejects_same_generation_with_tampered_state_plaintext() -> Result<()> {
    let secret_store = SnapshotSecretStore::default();
    let mut monotonic = InMemoryMonotonicVersionStore::new();
    let id = replay_state_id();

    let marker = save_initial_rollback_protected_state(
        &secret_store,
        &mut monotonic,
        &id,
        b"authentic-replay-state-v1".to_vec(),
    )?;

    let state_key = id.state_record_key(marker.generation());
    secret_store.overwrite_record_plaintext(&state_key, b"tampered-same-generation".to_vec())?;

    assert!(load_rollback_protected_state(&secret_store, &monotonic, &id).is_err());

    Ok(())
}
