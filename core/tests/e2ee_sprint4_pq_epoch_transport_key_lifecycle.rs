#![cfg(feature = "mlkem-pqcrypto")]

use std::collections::HashMap;

use anyhow::{bail, Result};
use safe_e2ee_core::general_sparse_pq::{GeneralSparsePQState, SparsePQReceiveResult};
use safe_e2ee_core::mldsa_identity::MLDSAIdentityKeyPair;
use safe_e2ee_core::pq_epoch_transport::{
    ExpectedPQEpochBatchIdentity, PQEpochKeyLifecycleStatus, PQEpochPrivateKeyStore,
    SignedPQEpochKeyBatch,
};
use vodozemac::olm::Account;

const BOB_USER_ID: &str = "@bob:example.org";
const BOB_DEVICE_ID: &str = "BOB_DEVICE";
const VALID_FROM: u64 = 1_000;
const EXPIRES_AT: u64 = 2_000;

#[test]
fn signed_epoch_batch_is_identity_bound_versioned_and_rollback_safe() -> Result<()> {
    let bob_account = Account::new();
    let bob_mldsa = MLDSAIdentityKeyPair::new();
    let mut bob_store = PQEpochPrivateKeyStore::new(10_000);
    let generation_one_keys = bob_store.generate_batch(1, 3, VALID_FROM, EXPIRES_AT)?;

    let batch = SignedPQEpochKeyBatch::sign(
        &bob_account,
        &bob_mldsa,
        BOB_USER_ID,
        BOB_DEVICE_ID,
        1,
        VALID_FROM,
        EXPIRES_AT,
        generation_one_keys.clone(),
    )?;

    let encoded = batch.to_canonical_frame_bytes()?;
    let decoded = SignedPQEpochKeyBatch::from_canonical_frame_bytes(&encoded)?;

    decoded.verify(
        ExpectedPQEpochBatchIdentity::new(BOB_USER_ID, BOB_DEVICE_ID),
        bob_account.ed25519_key(),
        &bob_mldsa.public_key_bytes(),
        1_500,
        1,
    )?;

    assert!(decoded
        .verify(
            ExpectedPQEpochBatchIdentity::new("@mallory:example.org", BOB_DEVICE_ID),
            bob_account.ed25519_key(),
            &bob_mldsa.public_key_bytes(),
            1_500,
            1,
        )
        .is_err());

    assert!(decoded
        .verify(
            ExpectedPQEpochBatchIdentity::new(BOB_USER_ID, BOB_DEVICE_ID),
            bob_account.ed25519_key(),
            &bob_mldsa.public_key_bytes(),
            2_001,
            1,
        )
        .is_err());

    let mut alice = GeneralSparsePQState::try_new(1, Vec::new(), HashMap::new())?;
    assert_eq!(
        alice.install_verified_peer_prekey_batch(
            &decoded,
            BOB_USER_ID,
            BOB_DEVICE_ID,
            bob_account.ed25519_key(),
            &bob_mldsa.public_key_bytes(),
            1_500,
        )?,
        3
    );
    assert_eq!(alice.peer_prekey_generation(), 1);
    assert_eq!(alice.peer_prekey_inventory(), 3);

    assert!(alice
        .install_verified_peer_prekey_batch(
            &decoded,
            BOB_USER_ID,
            BOB_DEVICE_ID,
            bob_account.ed25519_key(),
            &bob_mldsa.public_key_bytes(),
            1_500,
        )
        .is_err());

    let reused_key_batch = SignedPQEpochKeyBatch::sign(
        &bob_account,
        &bob_mldsa,
        BOB_USER_ID,
        BOB_DEVICE_ID,
        2,
        VALID_FROM,
        EXPIRES_AT,
        vec![generation_one_keys[0].clone()],
    )?;

    assert!(alice
        .install_verified_peer_prekey_batch(
            &reused_key_batch,
            BOB_USER_ID,
            BOB_DEVICE_ID,
            bob_account.ed25519_key(),
            &bob_mldsa.public_key_bytes(),
            1_500,
        )
        .is_err());

    Ok(())
}

#[test]
fn epoch_private_key_is_consumed_only_after_receive_commit() -> Result<()> {
    let bob_account = Account::new();
    let bob_mldsa = MLDSAIdentityKeyPair::new();
    let mut bob_store = PQEpochPrivateKeyStore::new(20_000);
    let bob_prekeys = bob_store.generate_batch(1, 2, VALID_FROM, EXPIRES_AT)?;
    let first_key_id = bob_prekeys[0].key_id;
    let second_key_id = bob_prekeys[1].key_id;

    let batch = SignedPQEpochKeyBatch::sign(
        &bob_account,
        &bob_mldsa,
        BOB_USER_ID,
        BOB_DEVICE_ID,
        1,
        VALID_FROM,
        EXPIRES_AT,
        bob_prekeys,
    )?;

    let mut alice = GeneralSparsePQState::try_new(1, Vec::new(), HashMap::new())?;
    alice.install_verified_peer_prekey_batch(
        &batch,
        BOB_USER_ID,
        BOB_DEVICE_ID,
        bob_account.ed25519_key(),
        &bob_mldsa.public_key_bytes(),
        1_500,
    )?;

    let mut bob = GeneralSparsePQState::try_new_with_local_prekey_store(1, Vec::new(), bob_store)?;

    let prepared_send = alice.prepare_encrypt_next_header("sprint4-session")?;
    let send_step = prepared_send.as_send_step();
    alice.commit_send_step(&prepared_send)?;

    let receive_step = match bob.decrypt_next_header_at(
        "sprint4-session",
        send_step.message_number,
        send_step.epoch_id,
        send_step.epoch_message_index,
        send_step.pq_update.as_ref(),
        1_500,
    )? {
        SparsePQReceiveResult::Ready { receive_step, .. } => receive_step,
        SparsePQReceiveResult::PendingEpoch { epoch_id } => {
            bail!("unexpected pending epoch {epoch_id}")
        }
    };

    assert_eq!(
        bob.local_prekey_store().status(first_key_id),
        PQEpochKeyLifecycleStatus::Active
    );

    bob.commit_receive_step(&receive_step)?;

    assert_eq!(
        bob.local_prekey_store().status(first_key_id),
        PQEpochKeyLifecycleStatus::Consumed
    );
    assert!(bob.commit_receive_step(&receive_step).is_err());

    let second_send = alice.prepare_encrypt_next_header("sprint4-session")?;
    let second_step = second_send.as_send_step();
    alice.commit_send_step(&second_send)?;

    assert!(bob
        .decrypt_next_header_at(
            "sprint4-session",
            second_step.message_number,
            second_step.epoch_id,
            second_step.epoch_message_index,
            second_step.pq_update.as_ref(),
            EXPIRES_AT + 1,
        )
        .is_err());

    assert_eq!(
        bob.local_prekey_store_mut().retire_expired(EXPIRES_AT + 1),
        1
    );
    assert_eq!(
        bob.local_prekey_store().status(second_key_id),
        PQEpochKeyLifecycleStatus::Retired
    );

    Ok(())
}

#[test]
fn rotation_advances_generation_and_can_retire_old_unclaimed_keys() -> Result<()> {
    let mut store = PQEpochPrivateKeyStore::new(30_000);
    let generation_one = store.generate_batch(1, 2, 100, 200)?;
    let old_ids: Vec<u64> = generation_one.iter().map(|key| key.key_id).collect();

    let generation_two = store.generate_batch(2, 2, 150, 250)?;
    assert!(generation_two[0].key_id > old_ids[1]);
    assert_eq!(store.current_generation(), 2);

    assert_eq!(store.retire_before_generation(2), 2);
    for key_id in old_ids {
        assert_eq!(store.status(key_id), PQEpochKeyLifecycleStatus::Retired);
    }

    assert!(store.generate_batch(2, 1, 150, 250).is_err());
    assert!(store.generate_batch(1, 1, 150, 250).is_err());

    Ok(())
}
