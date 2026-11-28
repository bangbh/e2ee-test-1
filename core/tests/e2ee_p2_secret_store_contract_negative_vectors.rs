use std::collections::HashMap;
use std::sync::Mutex;

use anyhow::{anyhow, bail, Result};
use safe_e2ee_core::e2ee_secret_store::{
    E2eeSecretRecord, E2eeSecretRecordKey, E2eeSecretRecordType, E2eeSecretStore, SecretBytes,
};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

#[derive(Clone)]
struct SealedValue {
    ciphertext: Vec<u8>,
    aad: Vec<u8>,
    tag: [u8; 32],
    version: u64,
}

struct AuthenticatedTestSecretStore {
    master_key: [u8; 32],
    records: Mutex<HashMap<(String, String), SealedValue>>,
}

impl AuthenticatedTestSecretStore {
    fn new() -> Self {
        Self {
            master_key: [0xA5; 32],
            records: Mutex::new(HashMap::new()),
        }
    }

    fn raw_ciphertext(&self, key: &E2eeSecretRecordKey) -> Result<Vec<u8>> {
        let records = self.records.lock().map_err(|_| anyhow!("lock poisoned"))?;
        let value = records
            .get(&(key.namespace(), key.storage_key()))
            .ok_or_else(|| anyhow!("secret not found"))?;
        Ok(value.ciphertext.clone())
    }

    fn tamper_ciphertext(&self, key: &E2eeSecretRecordKey) -> Result<()> {
        let mut records = self.records.lock().map_err(|_| anyhow!("lock poisoned"))?;
        let value = records
            .get_mut(&(key.namespace(), key.storage_key()))
            .ok_or_else(|| anyhow!("secret not found"))?;
        if let Some(first) = value.ciphertext.first_mut() {
            *first ^= 0x80;
        } else {
            value.ciphertext.push(0x80);
        }
        Ok(())
    }

    fn tamper_tag(&self, key: &E2eeSecretRecordKey) -> Result<()> {
        let mut records = self.records.lock().map_err(|_| anyhow!("lock poisoned"))?;
        let value = records
            .get_mut(&(key.namespace(), key.storage_key()))
            .ok_or_else(|| anyhow!("secret not found"))?;
        value.tag[0] ^= 0x01;
        Ok(())
    }

    fn tamper_stored_aad(&self, key: &E2eeSecretRecordKey) -> Result<()> {
        let mut records = self.records.lock().map_err(|_| anyhow!("lock poisoned"))?;
        let value = records
            .get_mut(&(key.namespace(), key.storage_key()))
            .ok_or_else(|| anyhow!("secret not found"))?;
        value.aad.extend_from_slice(b"|evil-rebind");
        Ok(())
    }

    fn seal(&self, namespace: &str, key: &str, plaintext: &[u8], aad: &[u8]) -> SealedValue {
        let ciphertext = xor_with_derived_stream(&self.master_key, namespace, key, aad, plaintext);
        let tag = authentication_tag(&self.master_key, namespace, key, aad, &ciphertext);
        SealedValue {
            ciphertext,
            aad: aad.to_vec(),
            tag,
            version: aad_version(aad),
        }
    }
}

impl Default for AuthenticatedTestSecretStore {
    fn default() -> Self {
        Self::new()
    }
}

impl E2eeSecretStore for AuthenticatedTestSecretStore {
    fn put_secret(&self, namespace: &str, key: &str, plaintext: &[u8], aad: &[u8]) -> Result<()> {
        let sealed = self.seal(namespace, key, plaintext, aad);
        self.records
            .lock()
            .map_err(|_| anyhow!("lock poisoned"))?
            .insert((namespace.to_owned(), key.to_owned()), sealed);
        Ok(())
    }

    fn get_secret(&self, namespace: &str, key: &str, aad: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let records = self.records.lock().map_err(|_| anyhow!("lock poisoned"))?;
        let value = records
            .get(&(namespace.to_owned(), key.to_owned()))
            .ok_or_else(|| anyhow!("secret not found"))?;

        if value.aad != aad {
            bail!("secret record AAD mismatch");
        }

        let expected_tag =
            authentication_tag(&self.master_key, namespace, key, aad, &value.ciphertext);
        if value.tag != expected_tag {
            bail!("secret record authentication failed");
        }

        Ok(Zeroizing::new(xor_with_derived_stream(
            &self.master_key,
            namespace,
            key,
            aad,
            &value.ciphertext,
        )))
    }

    fn delete_secret(&self, namespace: &str, key: &str) -> Result<()> {
        self.records
            .lock()
            .map_err(|_| anyhow!("lock poisoned"))?
            .remove(&(namespace.to_owned(), key.to_owned()));
        Ok(())
    }

    fn compare_and_swap_record(
        &self,
        expected_version: u64,
        new_record: &E2eeSecretRecord,
    ) -> Result<()> {
        let namespace = new_record.key.namespace();
        let storage_key = new_record.key.storage_key();
        let sealed = self.seal(
            namespace.as_str(),
            storage_key.as_str(),
            new_record.secret.as_slice(),
            new_record.aad().as_slice(),
        );

        let mut records = self.records.lock().map_err(|_| anyhow!("lock poisoned"))?;
        let current = records
            .get(&(namespace.clone(), storage_key.clone()))
            .ok_or_else(|| anyhow!("secret not found for compare-and-swap"))?;

        if current.version != expected_version {
            bail!("secret record compare-and-swap version mismatch");
        }
        if new_record.key.version <= expected_version {
            bail!("secret record compare-and-swap must advance version");
        }

        records.insert((namespace, storage_key), sealed);
        Ok(())
    }
}

fn ratchet_key(version: u64) -> E2eeSecretRecordKey {
    E2eeSecretRecordKey::new(
        "@alice:example.org",
        "ALICE_PHONE",
        E2eeSecretRecordType::RatchetState,
        "session/@bob:example.org/BOB_PHONE",
        version,
    )
}

fn ratchet_record(version: u64, secret: &[u8]) -> E2eeSecretRecord {
    E2eeSecretRecord::new(ratchet_key(version), secret.to_vec())
}

fn aad_version(aad: &[u8]) -> u64 {
    let aad_text = String::from_utf8_lossy(aad);
    aad_text
        .rsplit_once("version=")
        .and_then(|(_, version)| version.parse::<u64>().ok())
        .unwrap_or(0)
}

fn authentication_tag(
    master_key: &[u8; 32],
    namespace: &str,
    key: &str,
    aad: &[u8],
    ciphertext: &[u8],
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"mpq-e2ee-test-secret-store-auth-v1");
    hasher.update(master_key);
    hash_len_prefixed(&mut hasher, namespace.as_bytes());
    hash_len_prefixed(&mut hasher, key.as_bytes());
    hash_len_prefixed(&mut hasher, aad);
    hash_len_prefixed(&mut hasher, ciphertext);

    let digest = hasher.finalize();
    let mut tag = [0_u8; 32];
    tag.copy_from_slice(&digest);
    tag
}

fn xor_with_derived_stream(
    master_key: &[u8; 32],
    namespace: &str,
    key: &str,
    aad: &[u8],
    input: &[u8],
) -> Vec<u8> {
    let mut output = Vec::with_capacity(input.len());
    let mut counter = 0_u64;

    while output.len() < input.len() {
        let mut hasher = Sha256::new();
        hasher.update(b"mpq-e2ee-test-secret-store-stream-v1");
        hasher.update(master_key);
        hash_len_prefixed(&mut hasher, namespace.as_bytes());
        hash_len_prefixed(&mut hasher, key.as_bytes());
        hash_len_prefixed(&mut hasher, aad);
        hasher.update(counter.to_be_bytes());
        let block = hasher.finalize();

        for byte in block {
            if output.len() == input.len() {
                break;
            }
            output.push(input[output.len()] ^ byte);
        }

        counter = counter.saturating_add(1);
    }

    output
}

fn hash_len_prefixed(hasher: &mut Sha256, bytes: &[u8]) {
    hasher.update((bytes.len() as u64).to_be_bytes());
    hasher.update(bytes);
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack
            .windows(needle.len())
            .any(|window| window == needle)
}

#[test]
fn authenticated_store_roundtrips_without_plaintext_at_rest() -> Result<()> {
    let store = AuthenticatedTestSecretStore::new();
    let secret = b"VERY_SECRET_RATCHET_STATE_DO_NOT_STORE_AS_PLAINTEXT";
    let record = ratchet_record(1, secret);

    store.put_record(&record)?;

    let raw_ciphertext = store.raw_ciphertext(&record.key)?;
    assert_ne!(raw_ciphertext.as_slice(), secret);
    assert!(!contains_subslice(&raw_ciphertext, secret));

    let loaded = store.get_record(&record.key)?;
    assert_eq!(loaded.as_slice(), secret);

    Ok(())
}

#[test]
fn record_context_is_bound_to_owner_device_type_record_id_and_version() -> Result<()> {
    let store = AuthenticatedTestSecretStore::new();
    let record = ratchet_record(7, b"ratchet-v7");
    store.put_record(&record)?;

    let wrong_owner = E2eeSecretRecordKey::new(
        "@mallory:example.org",
        "ALICE_PHONE",
        E2eeSecretRecordType::RatchetState,
        "session/@bob:example.org/BOB_PHONE",
        7,
    );
    let wrong_device = E2eeSecretRecordKey::new(
        "@alice:example.org",
        "ALICE_LAPTOP",
        E2eeSecretRecordType::RatchetState,
        "session/@bob:example.org/BOB_PHONE",
        7,
    );
    let wrong_type = E2eeSecretRecordKey::new(
        "@alice:example.org",
        "ALICE_PHONE",
        E2eeSecretRecordType::RoomSession,
        "session/@bob:example.org/BOB_PHONE",
        7,
    );
    let wrong_record_id = E2eeSecretRecordKey::new(
        "@alice:example.org",
        "ALICE_PHONE",
        E2eeSecretRecordType::RatchetState,
        "session/@charlie:example.org/CHARLIE_PHONE",
        7,
    );
    let wrong_version = E2eeSecretRecordKey::new(
        "@alice:example.org",
        "ALICE_PHONE",
        E2eeSecretRecordType::RatchetState,
        "session/@bob:example.org/BOB_PHONE",
        8,
    );

    for key in [
        wrong_owner,
        wrong_device,
        wrong_type,
        wrong_record_id,
        wrong_version,
    ] {
        assert!(store.get_record(&key).is_err());
    }

    assert_eq!(store.get_record(&record.key)?.as_slice(), b"ratchet-v7");

    Ok(())
}

#[test]
fn tampered_ciphertext_tag_or_aad_is_rejected() -> Result<()> {
    let store = AuthenticatedTestSecretStore::new();
    let record = ratchet_record(1, b"authenticated-secret-record");

    store.put_record(&record)?;
    store.tamper_ciphertext(&record.key)?;
    assert!(store.get_record(&record.key).is_err());

    store.put_record(&record)?;
    store.tamper_tag(&record.key)?;
    assert!(store.get_record(&record.key).is_err());

    store.put_record(&record)?;
    store.tamper_stored_aad(&record.key)?;
    assert!(store.get_record(&record.key).is_err());

    Ok(())
}

#[test]
fn compare_and_swap_requires_current_version_and_advances_atomically() -> Result<()> {
    let store = AuthenticatedTestSecretStore::new();
    let v1 = ratchet_record(1, b"ratchet-v1");
    let v2 = ratchet_record(2, b"ratchet-v2");
    let v3 = ratchet_record(3, b"ratchet-v3");

    store.put_record(&v1)?;
    store.compare_and_swap_record(1, &v2)?;

    assert!(store.get_record(&v1.key).is_err());
    assert_eq!(store.get_record(&v2.key)?.as_slice(), b"ratchet-v2");

    assert!(store.compare_and_swap_record(1, &v3).is_err());
    assert_eq!(store.get_record(&v2.key)?.as_slice(), b"ratchet-v2");

    assert!(store.compare_and_swap_record(2, &v2).is_err());
    assert_eq!(store.get_record(&v2.key)?.as_slice(), b"ratchet-v2");

    Ok(())
}

#[test]
fn delete_record_only_removes_the_exact_bound_record() -> Result<()> {
    let store = AuthenticatedTestSecretStore::new();
    let ratchet = ratchet_record(1, b"ratchet-v1");
    let room_key = E2eeSecretRecordKey::new(
        "@alice:example.org",
        "ALICE_PHONE",
        E2eeSecretRecordType::RoomSession,
        "!room:example.org/session-1",
        1,
    );
    let room_record = E2eeSecretRecord::new(room_key.clone(), b"room-session-v1".to_vec());

    store.put_record(&ratchet)?;
    store.put_record(&room_record)?;

    store.delete_record(&ratchet.key)?;

    assert!(store.get_record(&ratchet.key).is_err());
    assert_eq!(store.get_record(&room_key)?.as_slice(), b"room-session-v1");

    Ok(())
}

#[test]
fn debug_and_error_output_do_not_expose_secret_material() -> Result<()> {
    let store = AuthenticatedTestSecretStore::new();
    let secret = b"TOP_SECRET_BACKUP_KEY_MATERIAL";
    let record = E2eeSecretRecord::new(
        E2eeSecretRecordKey::new(
            "@alice:example.org",
            "ALICE_PHONE",
            E2eeSecretRecordType::BackupEncryptionKey,
            "backup/main",
            1,
        ),
        secret.to_vec(),
    );

    let secret_bytes = SecretBytes::new(secret.to_vec());
    let secret_debug = format!("{secret_bytes:?}");
    let record_debug = format!("{record:?}");

    assert!(secret_debug.contains("<redacted>"));
    assert!(record_debug.contains("<redacted>"));
    assert!(!secret_debug.contains("TOP_SECRET_BACKUP_KEY_MATERIAL"));
    assert!(!record_debug.contains("TOP_SECRET_BACKUP_KEY_MATERIAL"));

    store.put_record(&record)?;
    store.tamper_tag(&record.key)?;
    let error_text = store.get_record(&record.key).unwrap_err().to_string();

    assert!(!error_text.contains("TOP_SECRET_BACKUP_KEY_MATERIAL"));
    assert!(!error_text.contains("A5"));

    Ok(())
}
