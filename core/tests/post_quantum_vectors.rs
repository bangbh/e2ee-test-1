#![cfg(feature = "post-quantum")]

use std::sync::{Mutex, OnceLock};

use vodozemac::olm::{Account, OlmMessage, Session, SessionConfig};

use safe_e2ee_core::{
    device_bundle::DevicePublicBundle,
    ec_message_ratchet::{ECKeyPair, ECMessageRatchetState},
    ec_pq_epoch_envelope::EcPqEpochEnvelope,
    ec_pq_epoch_ratchet::{DecryptResult, EcPqEpochRatchetState},
    general_sparse_pq::{generate_pq_epoch_prekeys, GeneralSparsePQState},
    hybrid_olm_mlkem::{
        create_outbound_olm_mlkem_setup, open_initial_payload, seal_initial_payload,
    },
    mldsa_identity::MLDSAIdentityKeyPair,
    pq::PQKeyPair,
    public_key_directory::InMemoryPublicKeyDirectory,
    replay_protection::ReplayProtectionState,
    test_file_key_store::{
        reset_test_key_material_dir, save_account_pickle, save_local_identity_public_info,
        save_local_pq_private_prekeys, save_local_public_prekeys_copy, write_readme,
    },
};

const ALICE_USER_ID: &str = "@alice:example.org";
const BOB_USER_ID: &str = "@bob:example.org";

const ALICE_DEVICE_ID: &str = "ALICE_DEVICE";
const BOB_DEVICE_ID: &str = "BOB_DEVICE";

const ALICE_OWNER: &str = "alice";
const BOB_OWNER: &str = "bob";

const ALICE_PREKEY_START: u64 = 1000;
const BOB_PREKEY_START: u64 = 2000;

const PREKEY_COUNT: u64 = 50;

/// ML-KEM-768 ciphertext length.
const MLKEM768_CIPHERTEXT_LEN: usize = 1088;

const INITIAL_PLAINTEXT: &[u8] =
    b"vector initial: hybrid Olm/SafeMeet Olm-ML-KEM Session Binding setup + first sparse PQ epoch";

fn test_lock() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

struct VectorWorld {
    alice_session: Session,
    bob_session: Session,
    alice_triple: EcPqEpochRatchetState,
    bob_triple: EcPqEpochRatchetState,
    hybrid_session_id: String,
    initial_envelope: EcPqEpochEnvelope,
}

fn assert_envelope_vector(
    envelope: &EcPqEpochEnvelope,
    expected_message_number: u64,
    expected_epoch_id: u64,
    expected_epoch_message_index: u64,
    expected_receiver_prekey_id: Option<u64>,
) {
    assert_eq!(
        envelope.message_number, expected_message_number,
        "unexpected message_number"
    );

    assert_eq!(envelope.epoch_id, expected_epoch_id, "unexpected epoch_id");

    assert_eq!(
        envelope.epoch_message_index, expected_epoch_message_index,
        "unexpected epoch_message_index"
    );

    match (&envelope.pq_update, expected_receiver_prekey_id) {
        (Some(update), Some(expected_key_id)) => {
            assert_eq!(
                update.receiver_prekey_id, expected_key_id,
                "unexpected PQ receiver_prekey_id"
            );

            assert!(
                !update.pq_ciphertext.is_empty(),
                "PQ update ciphertext must not be empty"
            );
        }
        (None, None) => {}
        (Some(update), None) => {
            panic!(
                "unexpected PQ update with receiver_prekey_id={}",
                update.receiver_prekey_id
            );
        }
        (None, Some(expected_key_id)) => {
            panic!(
                "missing expected PQ update for receiver_prekey_id={}",
                expected_key_id
            );
        }
    }
}

fn expect_decrypted(result: DecryptResult, expected_plaintext: &[u8]) {
    match result {
        DecryptResult::Decrypted(actual) => {
            assert_eq!(
                actual.as_slice(),
                expected_plaintext,
                "decrypted plaintext mismatch"
            );
        }
        DecryptResult::Buffered => {
            panic!(
                "expected immediate decrypt, got Buffered for {:?}",
                String::from_utf8_lossy(expected_plaintext)
            );
        }
    }
}

fn expect_buffered(result: DecryptResult) {
    match result {
        DecryptResult::Buffered => {}
        DecryptResult::Decrypted(actual) => {
            panic!(
                "expected Buffered, got Decrypted({:?})",
                String::from_utf8_lossy(&actual)
            );
        }
    }
}

fn expect_pending_plaintexts(actual: Vec<Vec<u8>>, expected: &[&[u8]]) {
    assert_eq!(
        actual.len(),
        expected.len(),
        "unexpected pending plaintext count"
    );

    for (index, expected_plaintext) in expected.iter().enumerate() {
        assert_eq!(
            actual[index].as_slice(),
            *expected_plaintext,
            "pending plaintext mismatch at index {}",
            index
        );
    }
}

fn encrypt_one(
    sender_session: &mut Session,
    sender_triple: &mut EcPqEpochRatchetState,
    hybrid_session_id: &str,
    plaintext: &[u8],
) -> anyhow::Result<(EcPqEpochEnvelope, OlmMessage)> {
    let envelope_bytes = sender_triple.encrypt_next(hybrid_session_id, plaintext)?;

    let envelope = EcPqEpochEnvelope::from_bytes(&envelope_bytes)?;

    let olm_message = sender_session.encrypt(&envelope_bytes)?;

    Ok((envelope, olm_message))
}

fn decrypt_one(
    receiver_owner: &str,
    sender_device_id: &str,
    receiver_session: &mut Session,
    receiver_triple: &mut EcPqEpochRatchetState,
    hybrid_session_id: &str,
    olm_message: &OlmMessage,
) -> anyhow::Result<(EcPqEpochEnvelope, DecryptResult)> {
    let envelope_bytes = receiver_session.decrypt(olm_message)?;

    let envelope = EcPqEpochEnvelope::from_bytes(&envelope_bytes)?;

    let mut replay_protection = ReplayProtectionState::load(receiver_owner)?;

    replay_protection.reject_if_seen_ec_pq_epoch_envelope(
        sender_device_id,
        hybrid_session_id,
        &envelope,
    )?;

    let result = receiver_triple.decrypt_or_buffer(hybrid_session_id, &envelope_bytes)?;

    replay_protection.record_ec_pq_epoch_envelope(
        sender_device_id,
        hybrid_session_id,
        &envelope,
    )?;

    Ok((envelope, result))
}

fn setup_world(epoch_size: u64) -> anyhow::Result<VectorWorld> {
    reset_test_key_material_dir()?;
    write_readme()?;

    let mut alice = Account::new();
    let mut bob = Account::new();

    let alice_mldsa_identity = MLDSAIdentityKeyPair::new();
    let bob_mldsa_identity = MLDSAIdentityKeyPair::new();

    save_account_pickle(ALICE_OWNER, &alice)?;
    save_account_pickle(BOB_OWNER, &bob)?;

    save_local_identity_public_info(ALICE_OWNER, &alice)?;
    save_local_identity_public_info(BOB_OWNER, &bob)?;

    alice.generate_one_time_keys(1);
    bob.generate_one_time_keys(1);

    save_account_pickle(ALICE_OWNER, &alice)?;
    save_account_pickle(BOB_OWNER, &bob)?;

    let alice_one_time_key = *alice
        .one_time_keys()
        .values()
        .next()
        .expect("Alice must have one-time key");

    let bob_one_time_key = *bob
        .one_time_keys()
        .values()
        .next()
        .expect("Bob must have one-time key");

    let alice_initial_pq_for_bundle = PQKeyPair::new();
    let bob_initial_pq_for_bundle = PQKeyPair::new();

    let (alice_pq_prekeys_public, alice_pq_prekeys_private) =
        generate_pq_epoch_prekeys(ALICE_PREKEY_START, PREKEY_COUNT);

    let (bob_pq_prekeys_public, bob_pq_prekeys_private) =
        generate_pq_epoch_prekeys(BOB_PREKEY_START, PREKEY_COUNT);

    save_local_pq_private_prekeys(ALICE_OWNER, &alice_pq_prekeys_private)?;
    save_local_pq_private_prekeys(BOB_OWNER, &bob_pq_prekeys_private)?;

    save_local_public_prekeys_copy(ALICE_OWNER, &alice_pq_prekeys_public)?;
    save_local_public_prekeys_copy(BOB_OWNER, &bob_pq_prekeys_public)?;

    let alice_initial_ec = ECKeyPair::new();
    let bob_initial_ec = ECKeyPair::new();

    let alice_initial_ec_public = alice_initial_ec.public_key_bytes();
    let bob_initial_ec_public = bob_initial_ec.public_key_bytes();

    let mut key_server = InMemoryPublicKeyDirectory::new();

    let alice_public_bundle = DevicePublicBundle::create(
        ALICE_USER_ID,
        ALICE_DEVICE_ID,
        &alice,
        &alice_mldsa_identity,
        alice_one_time_key,
        &alice_initial_pq_for_bundle.pk,
    )?;

    let bob_public_bundle = DevicePublicBundle::create(
        BOB_USER_ID,
        BOB_DEVICE_ID,
        &bob,
        &bob_mldsa_identity,
        bob_one_time_key,
        &bob_initial_pq_for_bundle.pk,
    )?;

    key_server.publish_device_bundle(&alice_public_bundle)?;
    key_server.publish_device_bundle(&bob_public_bundle)?;

    key_server.upload_pq_epoch_prekeys(ALICE_USER_ID, ALICE_DEVICE_ID, alice_pq_prekeys_public)?;
    key_server.upload_pq_epoch_prekeys(BOB_USER_ID, BOB_DEVICE_ID, bob_pq_prekeys_public)?;

    let downloaded_bob_bundle = key_server.download_device_bundle(BOB_USER_ID, BOB_DEVICE_ID)?;
    let downloaded_alice_bundle =
        key_server.download_device_bundle(ALICE_USER_ID, ALICE_DEVICE_ID)?;

    downloaded_bob_bundle.verify(BOB_USER_ID, BOB_DEVICE_ID)?;
    downloaded_alice_bundle.verify(ALICE_USER_ID, ALICE_DEVICE_ID)?;

    let alice_claimed_bob_pq_prekeys =
        key_server.claim_pq_epoch_prekeys(BOB_USER_ID, BOB_DEVICE_ID, PREKEY_COUNT as usize)?;

    let bob_claimed_alice_pq_prekeys =
        key_server.claim_pq_epoch_prekeys(ALICE_USER_ID, ALICE_DEVICE_ID, PREKEY_COUNT as usize)?;

    let alice_ec_state = ECMessageRatchetState::new(alice_initial_ec, bob_initial_ec_public);
    let bob_ec_state = ECMessageRatchetState::new(bob_initial_ec, alice_initial_ec_public);

    let alice_pq_state = GeneralSparsePQState::try_new(
        epoch_size,
        alice_claimed_bob_pq_prekeys,
        alice_pq_prekeys_private,
    )?;

    let bob_pq_state = GeneralSparsePQState::try_new(
        epoch_size,
        bob_claimed_alice_pq_prekeys,
        bob_pq_prekeys_private,
    )?;

    let mut alice_triple = EcPqEpochRatchetState::new(alice_ec_state, alice_pq_state);
    let mut bob_triple = EcPqEpochRatchetState::new(bob_ec_state, bob_pq_state);

    let mut alice_session = alice.create_outbound_session(
        SessionConfig::version_1(),
        downloaded_bob_bundle.curve25519_key,
        downloaded_bob_bundle.one_time_key,
    )?;

    let alice_classical_olm_session_id = alice_session.session_id();

    let alice_olm_mlkem_setup = create_outbound_olm_mlkem_setup(
        &alice_classical_olm_session_id,
        &alice_public_bundle,
        &downloaded_bob_bundle,
    )?;

    assert_eq!(
        alice_olm_mlkem_setup.pq_ciphertext.len(),
        MLKEM768_CIPHERTEXT_LEN,
        "unexpected ML-KEM-768 ciphertext length"
    );

    let alice_first_envelope_bytes =
        alice_triple.encrypt_next(&alice_olm_mlkem_setup.hybrid_session_id, INITIAL_PLAINTEXT)?;

    let alice_first_envelope = EcPqEpochEnvelope::from_bytes(&alice_first_envelope_bytes)?;

    assert_envelope_vector(&alice_first_envelope, 0, 0, 0, Some(BOB_PREKEY_START));

    let alice_first_hybrid_envelope = seal_initial_payload(
        &alice_olm_mlkem_setup,
        &alice_classical_olm_session_id,
        &alice_public_bundle,
        &downloaded_bob_bundle,
        &alice_first_envelope_bytes,
    )?;

    let alice_first_olm = alice_session.encrypt(&alice_first_hybrid_envelope)?;

    let pre_key_message = match alice_first_olm.clone() {
        OlmMessage::PreKey(message) => message,
        OlmMessage::Normal(_) => {
            panic!("first Olm message must be PreKey");
        }
    };

    let inbound_result = bob.create_inbound_session(
        SessionConfig::version_1(),
        downloaded_alice_bundle.curve25519_key,
        &pre_key_message,
    )?;

    let mut bob_session = inbound_result.session;
    let bob_first_received_hybrid_envelope = inbound_result.plaintext;

    let mut bob_initial_replay = ReplayProtectionState::load(BOB_OWNER)?;

    bob_initial_replay.reject_if_seen_initial_hybrid_setup(
        ALICE_DEVICE_ID,
        &bob_first_received_hybrid_envelope,
    )?;

    bob_initial_replay
        .record_initial_hybrid_setup(ALICE_DEVICE_ID, &bob_first_received_hybrid_envelope)?;

    assert!(
        bob_initial_replay
            .reject_if_seen_initial_hybrid_setup(
                ALICE_DEVICE_ID,
                &bob_first_received_hybrid_envelope
            )
            .is_err(),
        "initial SafeMeet Olm-ML-KEM Session Binding replay was not rejected"
    );

    let bob_classical_olm_session_id = bob_session.session_id();

    assert_eq!(
        alice_classical_olm_session_id, bob_classical_olm_session_id,
        "classical Olm session id mismatch"
    );

    let bob_olm_mlkem_open = open_initial_payload(
        &bob_classical_olm_session_id,
        &downloaded_alice_bundle,
        &bob_public_bundle,
        &bob_initial_pq_for_bundle,
        &bob_first_received_hybrid_envelope,
    )?;

    assert_eq!(
        bob_olm_mlkem_open.pq_ciphertext.len(),
        MLKEM768_CIPHERTEXT_LEN,
        "unexpected decapsulated ML-KEM-768 ciphertext length"
    );

    assert_eq!(
        alice_olm_mlkem_setup.hybrid_session_id, bob_olm_mlkem_open.hybrid_session_id,
        "hybrid SafeMeet Olm-ML-KEM Session Binding session id mismatch"
    );

    assert_ne!(
        alice_classical_olm_session_id, bob_olm_mlkem_open.hybrid_session_id,
        "hybrid session id must not equal classical Olm session id"
    );

    let hybrid_session_id = bob_olm_mlkem_open.hybrid_session_id.clone();
    let bob_first_received_envelope = bob_olm_mlkem_open.plaintext;

    assert_eq!(
        bob_first_received_envelope, alice_first_envelope_bytes,
        "SafeMeet Olm-ML-KEM Session Binding-opened plaintext must equal Alice's inner sparse envelope"
    );

    let first_received_envelope_info = EcPqEpochEnvelope::from_bytes(&bob_first_received_envelope)?;

    assert_envelope_vector(
        &first_received_envelope_info,
        0,
        0,
        0,
        Some(BOB_PREKEY_START),
    );

    let mut bob_triple_replay = ReplayProtectionState::load(BOB_OWNER)?;

    bob_triple_replay.reject_if_seen_ec_pq_epoch_envelope(
        ALICE_DEVICE_ID,
        &hybrid_session_id,
        &first_received_envelope_info,
    )?;

    let result = bob_triple.decrypt_or_buffer(&hybrid_session_id, &bob_first_received_envelope)?;

    bob_triple_replay.record_ec_pq_epoch_envelope(
        ALICE_DEVICE_ID,
        &hybrid_session_id,
        &first_received_envelope_info,
    )?;

    expect_decrypted(result, INITIAL_PLAINTEXT);

    let pending = bob_triple.try_decrypt_pending(&hybrid_session_id)?;

    assert!(
        pending.is_empty(),
        "initial message should not leave pending plaintexts"
    );

    Ok(VectorWorld {
        alice_session,
        bob_session,
        alice_triple,
        bob_triple,
        hybrid_session_id,
        initial_envelope: first_received_envelope_info,
    })
}

#[test]
fn olm_mlkem_setup_and_initial_envelope_vector() -> anyhow::Result<()> {
    let _guard = test_lock()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());

    let world = setup_world(2)?;

    assert_envelope_vector(&world.initial_envelope, 0, 0, 0, Some(BOB_PREKEY_START));

    let replay = ReplayProtectionState::load(BOB_OWNER)?;

    assert!(
        replay
            .reject_if_seen_ec_pq_epoch_envelope(
                ALICE_DEVICE_ID,
                &world.hybrid_session_id,
                &world.initial_envelope,
            )
            .is_err(),
        "EC-PQ epoch envelope replay for initial message was not rejected"
    );

    Ok(())
}

#[test]
fn triple_replay_and_cross_epoch_out_of_order_vector() -> anyhow::Result<()> {
    let _guard = test_lock()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());

    let mut world = setup_world(2)?;

    let plaintexts: Vec<&[u8]> = vec![
        b"vector alice 1: old epoch, message index 1",
        b"vector alice 2: opens epoch 1 with Bob PQ prekey 2001",
        b"vector alice 3: epoch 1, arrives before opener and must buffer",
    ];

    let (env1, msg1) = encrypt_one(
        &mut world.alice_session,
        &mut world.alice_triple,
        &world.hybrid_session_id,
        plaintexts[0],
    )?;

    let (env2, msg2) = encrypt_one(
        &mut world.alice_session,
        &mut world.alice_triple,
        &world.hybrid_session_id,
        plaintexts[1],
    )?;

    let (env3, msg3) = encrypt_one(
        &mut world.alice_session,
        &mut world.alice_triple,
        &world.hybrid_session_id,
        plaintexts[2],
    )?;

    assert_envelope_vector(&env1, 1, 0, 1, None);
    assert_envelope_vector(&env2, 2, 1, 0, Some(BOB_PREKEY_START + 1));
    assert_envelope_vector(&env3, 3, 1, 1, None);

    // Deliver message 3 before message 2.
    // Message 3 belongs to epoch 1 but does not carry the PQ update,
    // so Bob must buffer it.
    let (received_env3, result3) = decrypt_one(
        BOB_OWNER,
        ALICE_DEVICE_ID,
        &mut world.bob_session,
        &mut world.bob_triple,
        &world.hybrid_session_id,
        &msg3,
    )?;

    assert_envelope_vector(&received_env3, 3, 1, 1, None);
    expect_buffered(result3);

    let pending_after_msg3 = world
        .bob_triple
        .try_decrypt_pending(&world.hybrid_session_id)?;

    assert!(
        pending_after_msg3.is_empty(),
        "message 3 should still be pending because epoch 1 opener has not arrived"
    );

    // Deliver message 2, which opens epoch 1 using Bob PQ prekey 2001.
    let (received_env2, result2) = decrypt_one(
        BOB_OWNER,
        ALICE_DEVICE_ID,
        &mut world.bob_session,
        &mut world.bob_triple,
        &world.hybrid_session_id,
        &msg2,
    )?;

    assert_envelope_vector(&received_env2, 2, 1, 0, Some(BOB_PREKEY_START + 1));
    expect_decrypted(result2, plaintexts[1]);

    let pending_after_msg2 = world
        .bob_triple
        .try_decrypt_pending(&world.hybrid_session_id)?;

    expect_pending_plaintexts(pending_after_msg2, &[plaintexts[2]]);

    // Replay protection must now reject message 2.
    let replay = ReplayProtectionState::load(BOB_OWNER)?;

    assert!(
        replay
            .reject_if_seen_ec_pq_epoch_envelope(
                ALICE_DEVICE_ID,
                &world.hybrid_session_id,
                &received_env2,
            )
            .is_err(),
        "EC-PQ epoch envelope replay for message 2 was not rejected"
    );

    // Deliver message 1 late.
    // This verifies the receiver can still decrypt a previous-epoch message
    // after already moving into epoch 1.
    let (received_env1, result1) = decrypt_one(
        BOB_OWNER,
        ALICE_DEVICE_ID,
        &mut world.bob_session,
        &mut world.bob_triple,
        &world.hybrid_session_id,
        &msg1,
    )?;

    assert_envelope_vector(&received_env1, 1, 0, 1, None);
    expect_decrypted(result1, plaintexts[0]);

    Ok(())
}

#[test]
fn same_epoch_skipped_message_keys_vector() -> anyhow::Result<()> {
    let _guard = test_lock()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());

    // Use epoch_size=4 so one epoch has enough room for true same-epoch skips.
    let mut world = setup_world(4)?;

    let plaintexts: Vec<&[u8]> = vec![
        b"vector bob 0: opens Bob epoch 0 with Alice PQ prekey 1000",
        b"vector bob 1: same epoch skipped key candidate 1",
        b"vector bob 2: same epoch skipped key candidate 2",
        b"vector bob 3: arrives before bob 1 and bob 2",
    ];

    let (env0, msg0) = encrypt_one(
        &mut world.bob_session,
        &mut world.bob_triple,
        &world.hybrid_session_id,
        plaintexts[0],
    )?;

    let (env1, msg1) = encrypt_one(
        &mut world.bob_session,
        &mut world.bob_triple,
        &world.hybrid_session_id,
        plaintexts[1],
    )?;

    let (env2, msg2) = encrypt_one(
        &mut world.bob_session,
        &mut world.bob_triple,
        &world.hybrid_session_id,
        plaintexts[2],
    )?;

    let (env3, msg3) = encrypt_one(
        &mut world.bob_session,
        &mut world.bob_triple,
        &world.hybrid_session_id,
        plaintexts[3],
    )?;

    assert_envelope_vector(&env0, 0, 0, 0, Some(ALICE_PREKEY_START));
    assert_envelope_vector(&env1, 1, 0, 1, None);
    assert_envelope_vector(&env2, 2, 0, 2, None);
    assert_envelope_vector(&env3, 3, 0, 3, None);

    // First, deliver Bob message 0 to establish Bob->Alice epoch 0.
    let (received_env0, result0) = decrypt_one(
        ALICE_OWNER,
        BOB_DEVICE_ID,
        &mut world.alice_session,
        &mut world.alice_triple,
        &world.hybrid_session_id,
        &msg0,
    )?;

    assert_envelope_vector(&received_env0, 0, 0, 0, Some(ALICE_PREKEY_START));
    expect_decrypted(result0, plaintexts[0]);

    // Then deliver message 3 before messages 1 and 2.
    // This should force the receiver to derive/store skipped keys
    // for message indexes 1 and 2.
    let (received_env3, result3) = decrypt_one(
        ALICE_OWNER,
        BOB_DEVICE_ID,
        &mut world.alice_session,
        &mut world.alice_triple,
        &world.hybrid_session_id,
        &msg3,
    )?;

    assert_envelope_vector(&received_env3, 3, 0, 3, None);
    expect_decrypted(result3, plaintexts[3]);

    let pending_after_msg3 = world
        .alice_triple
        .try_decrypt_pending(&world.hybrid_session_id)?;

    assert!(
        pending_after_msg3.is_empty(),
        "same-epoch skipped-key path should decrypt immediately, not buffer"
    );

    // Now deliver skipped messages 1 and 2.
    // These should decrypt using skipped message keys.
    let (received_env1, result1) = decrypt_one(
        ALICE_OWNER,
        BOB_DEVICE_ID,
        &mut world.alice_session,
        &mut world.alice_triple,
        &world.hybrid_session_id,
        &msg1,
    )?;

    assert_envelope_vector(&received_env1, 1, 0, 1, None);
    expect_decrypted(result1, plaintexts[1]);

    let (received_env2, result2) = decrypt_one(
        ALICE_OWNER,
        BOB_DEVICE_ID,
        &mut world.alice_session,
        &mut world.alice_triple,
        &world.hybrid_session_id,
        &msg2,
    )?;

    assert_envelope_vector(&received_env2, 2, 0, 2, None);
    expect_decrypted(result2, plaintexts[2]);

    Ok(())
}
