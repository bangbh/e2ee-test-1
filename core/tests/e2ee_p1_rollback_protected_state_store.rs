#![cfg(feature = "mlkem-pqcrypto")]

use std::collections::HashMap;
use std::sync::Mutex;

use anyhow::{anyhow, bail, Result};
use safe_e2ee_core::anti_rollback::{AntiRollbackDomain, InMemoryMonotonicVersionStore};
use safe_e2ee_core::e2ee_rollback_store::{
    decode_anti_rollback_marker, encode_anti_rollback_marker, load_rollback_protected_state,
    save_initial_rollback_protected_state, save_next_rollback_protected_state,
    RollbackProtectedStateId,
};
use safe_e2ee_core::e2ee_secret_store::{E2eeSecretStore, SecretBytes};
use safe_e2ee_core::production::prelude::ProductionE2eeContext;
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
    fn snapshot(&self) -> Result<HashMap<(String, String), StoredValue>> {
        Ok(self
            .records
            .lock()
            .map_err(|_| anyhow!("lock poisoned"))?
            .clone())
    }

    fn restore(&self, snapshot: HashMap<(String, String), StoredValue>) -> Result<()> {
        *self.records.lock().map_err(|_| anyhow!("lock poisoned"))? = snapshot;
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

fn verified_room_state_id() -> RollbackProtectedStateId {
    RollbackProtectedStateId::verified_room_state(
        "@alice:example.org",
        "ALICE_PHONE",
        "!room:example.org",
    )
}

#[test]
fn p1_initial_save_and_load_binds_state_to_monotonic_marker() -> Result<()> {
    let secret_store = SnapshotSecretStore::default();
    let mut monotonic = InMemoryMonotonicVersionStore::new();
    let id = verified_room_state_id();

    let marker = save_initial_rollback_protected_state(
        &secret_store,
        &mut monotonic,
        &id,
        SecretBytes::new(b"verified-room-state-v1".to_vec()),
    )?;

    assert_eq!(marker.generation(), 1);

    let loaded = load_rollback_protected_state(&secret_store, &monotonic, &id)?;
    assert_eq!(loaded.marker.generation(), 1);
    assert_eq!(loaded.state.as_slice(), b"verified-room-state-v1");

    Ok(())
}

#[test]
fn p1_rollback_of_secret_store_state_is_rejected_by_monotonic_generation() -> Result<()> {
    let secret_store = SnapshotSecretStore::default();
    let mut monotonic = InMemoryMonotonicVersionStore::new();
    let id = verified_room_state_id();

    save_initial_rollback_protected_state(&secret_store, &mut monotonic, &id, b"v1".to_vec())?;
    let v1_snapshot = secret_store.snapshot()?;

    let loaded_v1 = load_rollback_protected_state(&secret_store, &monotonic, &id)?;
    let marker_v2 = save_next_rollback_protected_state(
        &secret_store,
        &mut monotonic,
        &loaded_v1,
        b"v2".to_vec(),
    )?;
    assert_eq!(marker_v2.generation(), 2);

    assert_eq!(
        load_rollback_protected_state(&secret_store, &monotonic, &id)?
            .state
            .as_slice(),
        b"v2"
    );

    // Simulate attacker/local rollback of normal encrypted state storage only.
    // The monotonic store still remembers generation 2, so generation-1 state
    // must not be accepted.
    secret_store.restore(v1_snapshot)?;

    assert!(load_rollback_protected_state(&secret_store, &monotonic, &id).is_err());

    Ok(())
}

#[test]
fn p1_stale_loaded_state_cannot_commit_after_newer_generation() -> Result<()> {
    let secret_store = SnapshotSecretStore::default();
    let mut monotonic = InMemoryMonotonicVersionStore::new();
    let id = RollbackProtectedStateId::new(
        "@alice:example.org",
        "ALICE_PHONE",
        safe_e2ee_core::e2ee_secret_store::E2eeSecretRecordType::ReplayState,
        "room-key-replay-state",
        AntiRollbackDomain::ReplayState,
        "room-key-replay-state",
    );

    save_initial_rollback_protected_state(
        &secret_store,
        &mut monotonic,
        &id,
        b"replay-v1".to_vec(),
    )?;
    let stale_loaded_v1 = load_rollback_protected_state(&secret_store, &monotonic, &id)?;

    save_next_rollback_protected_state(
        &secret_store,
        &mut monotonic,
        &stale_loaded_v1,
        b"replay-v2".to_vec(),
    )?;

    assert!(save_next_rollback_protected_state(
        &secret_store,
        &mut monotonic,
        &stale_loaded_v1,
        b"stale-replay-v2".to_vec(),
    )
    .is_err());

    Ok(())
}

#[test]
fn p1_marker_encoding_rejects_wrong_scope_and_tampering() -> Result<()> {
    let secret_store = SnapshotSecretStore::default();
    let mut monotonic = InMemoryMonotonicVersionStore::new();
    let id = verified_room_state_id();

    let marker =
        save_initial_rollback_protected_state(&secret_store, &mut monotonic, &id, b"v1".to_vec())?;
    let encoded = encode_anti_rollback_marker(&marker);

    assert_eq!(
        decode_anti_rollback_marker(&id.anti_rollback_scope(), &encoded)?.generation(),
        1
    );

    let wrong_id = RollbackProtectedStateId::verified_room_state(
        "@alice:example.org",
        "ALICE_PHONE",
        "!other-room:example.org",
    );
    assert!(decode_anti_rollback_marker(&wrong_id.anti_rollback_scope(), &encoded).is_err());

    let mut tampered = encoded;
    tampered[0] ^= 0x80; // corrupt first length byte so domain parsing fails
    assert!(decode_anti_rollback_marker(&id.anti_rollback_scope(), &tampered).is_err());

    Ok(())
}

#[test]
fn p1_production_context_exposes_rollback_protected_wrappers() -> Result<()> {
    let secret_store = SnapshotSecretStore::default();
    let mut monotonic = InMemoryMonotonicVersionStore::new();
    let e2ee = ProductionE2eeContext::new();
    let id = verified_room_state_id();

    e2ee.save_initial_rollback_protected_state(
        &secret_store,
        &mut monotonic,
        &id,
        b"verified-v1".to_vec(),
    )?;

    let loaded = e2ee.load_rollback_protected_state(&secret_store, &monotonic, &id)?;
    assert_eq!(loaded.state.as_slice(), b"verified-v1");

    e2ee.save_next_rollback_protected_state(
        &secret_store,
        &mut monotonic,
        &loaded,
        b"verified-v2".to_vec(),
    )?;

    let loaded_v2 = e2ee.load_rollback_protected_state(&secret_store, &monotonic, &id)?;
    assert_eq!(loaded_v2.marker.generation(), 2);
    assert_eq!(loaded_v2.state.as_slice(), b"verified-v2");

    Ok(())
}
