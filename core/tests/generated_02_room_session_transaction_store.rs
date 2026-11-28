//! Generated regression tests: room-session transactional behavior and secret-store boundary.
//!
//! Goal:
//! - Verify room message decrypt steps do not mutate state until commit.
//! - Verify stale prepared decrypt commits fail closed after the session has advanced.
//! - Verify room inbound sessions are saved/loaded through an E2eeSecretStore with AAD binding.

use std::collections::HashMap;

type TransactionStoreRecordKey = (String, String);
type TransactionStoreRecordValue = (Vec<u8>, Vec<u8>);
type TransactionStoreRecords = HashMap<TransactionStoreRecordKey, TransactionStoreRecordValue>;
use std::sync::Mutex;

use anyhow::{anyhow, bail, Result};
use safe_e2ee_core::e2ee_secret_store::E2eeSecretStore;
use safe_e2ee_core::room_session::{
    RoomInboundSession, RoomInboundSessionStore, RoomOutboundSession,
};
use zeroize::Zeroizing;

#[derive(Default)]
struct AadCheckingStore {
    records: Mutex<TransactionStoreRecords>,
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

#[test]
fn generated_room_decrypt_prepare_does_not_commit_until_commit_is_called() -> Result<()> {
    let mut outbound =
        RoomOutboundSession::new("!room:example.org", "@alice:example.org", "ALICE_PHONE");
    let payload = outbound.room_key_payload();
    let mut inbound = RoomInboundSession::from_room_key_payload(payload);

    let message = outbound.encrypt_next(b"room-message-zero")?;
    let before_index = inbound.current_index;

    let step = inbound.prepare_decrypt(&message)?;

    // prepare_decrypt authenticated the message into a private staged step, but has not mutated
    // the caller's inbound session yet.
    assert_eq!(inbound.current_index, before_index);

    let plaintext = step.commit(&mut inbound)?;
    assert_eq!(plaintext.as_slice(), b"room-message-zero");
    assert!(inbound.current_index > before_index);

    // Replay of the same room message index must be rejected after commit.
    assert!(inbound.decrypt(&message).is_err());

    Ok(())
}

#[test]
fn generated_room_decrypt_stale_prepared_step_fails_closed() -> Result<()> {
    let mut outbound =
        RoomOutboundSession::new("!room:example.org", "@alice:example.org", "ALICE_PHONE");
    let payload = outbound.room_key_payload();
    let mut inbound = RoomInboundSession::from_room_key_payload(payload);

    let message_0 = outbound.encrypt_next(b"message-0")?;
    let message_1 = outbound.encrypt_next(b"message-1")?;

    let prepared_for_message_0 = inbound.prepare_decrypt(&message_0)?;

    // Advance the actual inbound state using a later message. This makes the old prepared step
    // stale and should prevent overwriting newer state.
    assert_eq!(inbound.decrypt(&message_1)?.as_slice(), b"message-1");

    assert!(prepared_for_message_0.commit(&mut inbound).is_err());

    Ok(())
}

#[test]
fn generated_room_inbound_session_store_roundtrips_through_secret_store_with_aad() -> Result<()> {
    let mut outbound =
        RoomOutboundSession::new("!room:example.org", "@alice:example.org", "ALICE_PHONE");
    let inbound = RoomInboundSession::from_room_key_payload(outbound.room_key_payload());
    let key = inbound.session_key();

    let store = AadCheckingStore::default();
    let mut sessions = RoomInboundSessionStore::new();
    sessions.insert(inbound);

    sessions.save_session_to_secret_store(&store, "@bob:example.org", "BOB_PHONE", &key)?;

    let mut loaded = RoomInboundSessionStore::new();
    loaded.load_and_insert_session_from_secret_store(
        &store,
        "@bob:example.org",
        "BOB_PHONE",
        &key,
    )?;
    assert_eq!(loaded.session_count(), 1);

    let ciphertext = outbound.encrypt_next(b"stored-session-can-decrypt")?;
    assert_eq!(
        loaded.decrypt(&ciphertext)?.as_slice(),
        b"stored-session-can-decrypt"
    );

    // Wrong owner/device changes AAD/namespace and must not load the same secret.
    assert!(RoomInboundSessionStore::load_session_from_secret_store(
        &store,
        "@mallory:example.org",
        "MALLORY_PHONE",
        &key,
    )
    .is_err());

    RoomInboundSessionStore::delete_session_from_secret_store(
        &store,
        "@bob:example.org",
        "BOB_PHONE",
        &key,
    )?;

    assert!(RoomInboundSessionStore::load_session_from_secret_store(
        &store,
        "@bob:example.org",
        "BOB_PHONE",
        &key,
    )
    .is_err());

    Ok(())
}
