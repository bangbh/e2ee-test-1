#![cfg(feature = "post-quantum")]

use std::sync::{Mutex, OnceLock};

use vodozemac::olm::{Account, OlmMessage, Session, SessionConfig};

use safe_e2ee_core::{
    device_bundle::{DevicePublicBundle, ExpectedDeviceIdentity},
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
    trust_store::{TrustStore, VerificationState},
};

const ALICE_USER_ID: &str = "@alice:example.org";
const BOB_USER_ID: &str = "@bob:example.org";

const ALICE_DEVICE_ID: &str = "ALICE_DEVICE";
const BOB_DEVICE_ID: &str = "BOB_DEVICE";

const WRONG_SENDER_DEVICE_ID: &str = "WRONG_SENDER_DEVICE";

const ALICE_OWNER: &str = "alice";
const BOB_OWNER: &str = "bob";

const ALICE_PREKEY_START: u64 = 1000;
const BOB_PREKEY_START: u64 = 2000;

const PREKEY_COUNT: u64 = 50;

const INITIAL_PLAINTEXT: &[u8] =
    b"negative vector initial: hybrid Olm/SafeMeet Olm-ML-KEM Session Binding setup";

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
    initial_hybrid_envelope: Vec<u8>,
    initial_inner_envelope: EcPqEpochEnvelope,
}

struct TrustWorld {
    alice_public_bundle: DevicePublicBundle,
    bob_public_bundle: DevicePublicBundle,
    downloaded_alice_bundle: DevicePublicBundle,
    downloaded_bob_bundle: DevicePublicBundle,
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

fn encrypt_inner_bytes(
    sender_triple: &mut EcPqEpochRatchetState,
    hybrid_session_id: &str,
    plaintext: &[u8],
) -> anyhow::Result<(EcPqEpochEnvelope, Vec<u8>)> {
    let envelope_bytes = sender_triple.encrypt_next(hybrid_session_id, plaintext)?;

    let envelope = EcPqEpochEnvelope::from_bytes(&envelope_bytes)?;

    Ok((envelope, envelope_bytes))
}

fn encrypt_one(
    sender_session: &mut Session,
    sender_triple: &mut EcPqEpochRatchetState,
    hybrid_session_id: &str,
    plaintext: &[u8],
) -> anyhow::Result<(EcPqEpochEnvelope, OlmMessage)> {
    let (envelope, envelope_bytes) =
        encrypt_inner_bytes(sender_triple, hybrid_session_id, plaintext)?;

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
        alice_olm_mlkem_setup.hybrid_session_id, bob_olm_mlkem_open.hybrid_session_id,
        "hybrid SafeMeet Olm-ML-KEM Session Binding session id mismatch"
    );

    let hybrid_session_id = bob_olm_mlkem_open.hybrid_session_id.clone();

    let bob_first_received_envelope = bob_olm_mlkem_open.plaintext;

    assert_eq!(
        bob_first_received_envelope, alice_first_envelope_bytes,
        "SafeMeet Olm-ML-KEM Session Binding-opened plaintext must equal Alice's inner sparse envelope"
    );

    let first_received_envelope_info = EcPqEpochEnvelope::from_bytes(&bob_first_received_envelope)?;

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

    Ok(VectorWorld {
        alice_session,
        bob_session,
        alice_triple,
        bob_triple,
        hybrid_session_id,
        initial_hybrid_envelope: bob_first_received_hybrid_envelope,
        initial_inner_envelope: first_received_envelope_info,
    })
}

fn setup_trust_world() -> anyhow::Result<TrustWorld> {
    reset_test_key_material_dir()?;
    write_readme()?;

    let mut alice = Account::new();
    let mut bob = Account::new();

    let alice_mldsa_identity = MLDSAIdentityKeyPair::new();
    let bob_mldsa_identity = MLDSAIdentityKeyPair::new();

    alice.generate_one_time_keys(1);
    bob.generate_one_time_keys(1);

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

    let mut key_server = InMemoryPublicKeyDirectory::new();

    key_server.publish_device_bundle(&alice_public_bundle)?;
    key_server.publish_device_bundle(&bob_public_bundle)?;

    let downloaded_alice_bundle =
        key_server.download_device_bundle(ALICE_USER_ID, ALICE_DEVICE_ID)?;

    let downloaded_bob_bundle = key_server.download_device_bundle(BOB_USER_ID, BOB_DEVICE_ID)?;

    downloaded_alice_bundle.verify(ALICE_USER_ID, ALICE_DEVICE_ID)?;

    downloaded_bob_bundle.verify(BOB_USER_ID, BOB_DEVICE_ID)?;

    Ok(TrustWorld {
        alice_public_bundle,
        bob_public_bundle,
        downloaded_alice_bundle,
        downloaded_bob_bundle,
    })
}

#[test]
fn duplicate_normal_message_must_be_rejected() -> anyhow::Result<()> {
    let _guard = test_lock().lock().unwrap();

    let mut world = setup_world(2)?;

    let plaintext = b"negative duplicate normal message: this must not be accepted twice";

    let (sent_envelope, olm_message) = encrypt_one(
        &mut world.alice_session,
        &mut world.alice_triple,
        &world.hybrid_session_id,
        plaintext,
    )?;

    assert_envelope_vector(&sent_envelope, 1, 0, 1, None);

    let (received_envelope, result) = decrypt_one(
        BOB_OWNER,
        ALICE_DEVICE_ID,
        &mut world.bob_session,
        &mut world.bob_triple,
        &world.hybrid_session_id,
        &olm_message,
    )?;

    expect_decrypted(result, plaintext);

    let duplicate_decrypt_attempt = world.bob_session.decrypt(&olm_message);

    match duplicate_decrypt_attempt {
        Err(_) => {
            // Acceptable: Olm/session layer rejected the duplicate directly.
        }
        Ok(duplicate_envelope_bytes) => {
            let duplicate_envelope = EcPqEpochEnvelope::from_bytes(&duplicate_envelope_bytes)?;

            assert_eq!(
                duplicate_envelope.message_number, received_envelope.message_number,
                "duplicate decrypted to a different envelope"
            );

            let mut replay = ReplayProtectionState::load(BOB_OWNER)?;

            assert!(
                replay
                    .reject_if_seen_ec_pq_epoch_envelope(
                        ALICE_DEVICE_ID,
                        &world.hybrid_session_id,
                        &duplicate_envelope,
                    )
                    .is_err(),
                "duplicate normal message was not rejected by replay protection"
            );
        }
    }

    Ok(())
}

#[test]
fn replay_initial_hybrid_setup_must_be_rejected() -> anyhow::Result<()> {
    let _guard = test_lock().lock().unwrap();

    let world = setup_world(2)?;

    let mut replay = ReplayProtectionState::load(BOB_OWNER)?;

    assert!(
        replay
            .reject_if_seen_initial_hybrid_setup(ALICE_DEVICE_ID, &world.initial_hybrid_envelope,)
            .is_err(),
        "initial SafeMeet Olm-ML-KEM Session Binding replay was not rejected"
    );

    let mut triple_replay = ReplayProtectionState::load(BOB_OWNER)?;

    assert!(
        triple_replay
            .reject_if_seen_ec_pq_epoch_envelope(
                ALICE_DEVICE_ID,
                &world.hybrid_session_id,
                &world.initial_inner_envelope,
            )
            .is_err(),
        "initial inner EC-PQ epoch envelope replay was not rejected"
    );

    Ok(())
}

#[test]
fn wrong_sender_device_id_should_not_poison_replay_state() -> anyhow::Result<()> {
    let _guard = test_lock().lock().unwrap();

    let mut world = setup_world(2)?;

    let plaintext = b"negative wrong sender device id should not poison replay state";

    let (sent_envelope, olm_message) = encrypt_one(
        &mut world.alice_session,
        &mut world.alice_triple,
        &world.hybrid_session_id,
        plaintext,
    )?;

    let mut replay = ReplayProtectionState::load(BOB_OWNER)?;

    replay.reject_if_seen_ec_pq_epoch_envelope(
        WRONG_SENDER_DEVICE_ID,
        &world.hybrid_session_id,
        &sent_envelope,
    )?;

    replay.record_ec_pq_epoch_envelope(
        WRONG_SENDER_DEVICE_ID,
        &world.hybrid_session_id,
        &sent_envelope,
    )?;

    let mut replay_after_wrong_sender_record = ReplayProtectionState::load(BOB_OWNER)?;

    assert!(
        replay_after_wrong_sender_record
            .reject_if_seen_ec_pq_epoch_envelope(
                ALICE_DEVICE_ID,
                &world.hybrid_session_id,
                &sent_envelope,
            )
            .is_ok(),
        "recording under wrong sender_device_id poisoned the real sender replay state"
    );

    let (_received_envelope, result) = decrypt_one(
        BOB_OWNER,
        ALICE_DEVICE_ID,
        &mut world.bob_session,
        &mut world.bob_triple,
        &world.hybrid_session_id,
        &olm_message,
    )?;

    expect_decrypted(result, plaintext);

    Ok(())
}

#[test]
fn tampered_envelope_bytes_must_fail_decrypt_or_parse() -> anyhow::Result<()> {
    let _guard = test_lock().lock().unwrap();

    let mut world = setup_world(2)?;

    let plaintext = b"negative tampered envelope bytes must not authenticate";

    let (_envelope, envelope_bytes) =
        encrypt_inner_bytes(&mut world.alice_triple, &world.hybrid_session_id, plaintext)?;

    assert!(
        envelope_bytes.len() > 16,
        "envelope unexpectedly too short to tamper safely"
    );

    let mut tampered = envelope_bytes.clone();

    let last_index = tampered
        .len()
        .checked_sub(1)
        .expect("tampered envelope must not be empty");

    tampered[last_index] ^= 0x01;

    match EcPqEpochEnvelope::from_bytes(&tampered) {
        Err(_) => {
            // Acceptable: parser rejected corrupted wire bytes.
        }
        Ok(_parsed_tampered_envelope) => {
            let decrypt_result = world
                .bob_triple
                .decrypt_or_buffer(&world.hybrid_session_id, &tampered);

            assert!(
                decrypt_result.is_err(),
                "tampered envelope parsed and decrypted/buffered successfully"
            );
        }
    }

    Ok(())
}

#[test]
fn prekey_exhaustion_must_fail_safely() -> anyhow::Result<()> {
    let _guard = test_lock().lock().unwrap();

    // epoch_size=1 means every message opens a new PQ epoch and consumes
    // one claimed peer PQ public prekey.
    //
    // setup_world(1) already sends the initial Alice message and consumes
    // Bob prekey 2000.
    let mut world = setup_world(1)?;

    for offset in 1..PREKEY_COUNT {
        let plaintext = format!("prekey exhaustion vector message offset {}", offset);

        let (envelope, _bytes) = encrypt_inner_bytes(
            &mut world.alice_triple,
            &world.hybrid_session_id,
            plaintext.as_bytes(),
        )?;

        assert_envelope_vector(
            &envelope,
            offset,
            offset,
            0,
            Some(BOB_PREKEY_START + offset),
        );
    }

    let exhausted_result = world.alice_triple.encrypt_next(
        &world.hybrid_session_id,
        b"this message should fail because Bob PQ prekeys are exhausted",
    );

    assert!(
        exhausted_result.is_err(),
        "prekey exhaustion did not fail safely"
    );

    Ok(())
}

#[test]
fn pending_buffer_should_not_decrypt_until_epoch_opener_arrives() -> anyhow::Result<()> {
    let _guard = test_lock().lock().unwrap();

    let mut world = setup_world(2)?;

    let plaintext_1 = b"pending vector alice 1: still epoch 0";

    let plaintext_2 = b"pending vector alice 2: opens epoch 1 with Bob PQ prekey 2001";

    let plaintext_3 = b"pending vector alice 3: epoch 1 follower, arrives before opener";

    let (env1, _msg1) = encrypt_one(
        &mut world.alice_session,
        &mut world.alice_triple,
        &world.hybrid_session_id,
        plaintext_1,
    )?;

    let (env2, msg2) = encrypt_one(
        &mut world.alice_session,
        &mut world.alice_triple,
        &world.hybrid_session_id,
        plaintext_2,
    )?;

    let (env3, msg3) = encrypt_one(
        &mut world.alice_session,
        &mut world.alice_triple,
        &world.hybrid_session_id,
        plaintext_3,
    )?;

    assert_envelope_vector(&env1, 1, 0, 1, None);

    assert_envelope_vector(&env2, 2, 1, 0, Some(BOB_PREKEY_START + 1));

    assert_envelope_vector(&env3, 3, 1, 1, None);

    // Deliver message 3 before message 2.
    // It belongs to epoch 1 but does not carry the PQ opener.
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

    let pending_before_opener = world
        .bob_triple
        .try_decrypt_pending(&world.hybrid_session_id)?;

    assert!(
        pending_before_opener.is_empty(),
        "pending message decrypted before epoch opener arrived"
    );

    // Now deliver message 2, the epoch opener.
    let (received_env2, result2) = decrypt_one(
        BOB_OWNER,
        ALICE_DEVICE_ID,
        &mut world.bob_session,
        &mut world.bob_triple,
        &world.hybrid_session_id,
        &msg2,
    )?;

    assert_envelope_vector(&received_env2, 2, 1, 0, Some(BOB_PREKEY_START + 1));

    expect_decrypted(result2, plaintext_2);

    let pending_after_opener = world
        .bob_triple
        .try_decrypt_pending(&world.hybrid_session_id)?;

    assert_eq!(
        pending_after_opener.len(),
        1,
        "expected exactly one pending message to decrypt after opener"
    );

    assert_eq!(
        pending_after_opener[0].as_slice(),
        plaintext_3,
        "wrong pending plaintext decrypted after opener"
    );

    Ok(())
}

#[test]
fn malicious_replacement_bundle_must_be_rejected_by_tofu() -> anyhow::Result<()> {
    let _guard = test_lock().lock().unwrap();

    let trust_world = setup_trust_world()?;

    let mut alice_trust_store = TrustStore::load(ALICE_OWNER)?;

    alice_trust_store.verify_or_pin_bundle(&trust_world.downloaded_bob_bundle)?;

    let mut mallory_as_bob = Account::new();
    let mallory_mldsa_identity = MLDSAIdentityKeyPair::new();

    mallory_as_bob.generate_one_time_keys(1);

    let mallory_bob_one_time_key = *mallory_as_bob
        .one_time_keys()
        .values()
        .next()
        .expect("Mallory-as-Bob must have one-time key");

    let mallory_bob_pq_for_bundle = PQKeyPair::new();

    let malicious_bob_bundle = DevicePublicBundle::create(
        BOB_USER_ID,
        BOB_DEVICE_ID,
        &mallory_as_bob,
        &mallory_mldsa_identity,
        mallory_bob_one_time_key,
        &mallory_bob_pq_for_bundle.pk,
    )?;

    malicious_bob_bundle.verify(BOB_USER_ID, BOB_DEVICE_ID)?;

    assert!(
        alice_trust_store
            .verify_or_pin_bundle(&malicious_bob_bundle)
            .is_err(),
        "TOFU accepted malicious Bob replacement bundle"
    );

    Ok(())
}

#[test]
fn safety_number_must_match_alice_and_bob_view() -> anyhow::Result<()> {
    let _guard = test_lock().lock().unwrap();

    let trust_world = setup_trust_world()?;

    let mut alice_trust_store = TrustStore::load(ALICE_OWNER)?;

    let mut bob_trust_store = TrustStore::load(BOB_OWNER)?;

    alice_trust_store.verify_or_pin_bundle(&trust_world.downloaded_bob_bundle)?;

    bob_trust_store.verify_or_pin_bundle(&trust_world.downloaded_alice_bundle)?;

    let alice_view_safety_number = TrustStore::safety_number(
        &trust_world.alice_public_bundle,
        &trust_world.downloaded_bob_bundle,
    );

    let bob_view_safety_number = TrustStore::safety_number(
        &trust_world.downloaded_alice_bundle,
        &trust_world.bob_public_bundle,
    );

    assert_eq!(
        alice_view_safety_number, bob_view_safety_number,
        "Alice and Bob safety-number views do not match"
    );

    assert!(
        !alice_view_safety_number.trim().is_empty(),
        "safety number must not be empty"
    );

    Ok(())
}
#[test]
fn safety_number_mismatch_must_not_verify_device() -> anyhow::Result<()> {
    let _guard = test_lock().lock().unwrap();

    let trust_world = setup_trust_world()?;

    let mut alice_trust_store = TrustStore::load(ALICE_OWNER)?;

    let result = alice_trust_store.mark_verified_after_safety_number_match(
        ExpectedDeviceIdentity::new(BOB_USER_ID, BOB_DEVICE_ID),
        "ffff ffff ffff ffff ffff ffff ffff ffff ffff ffff ffff ffff",
        &trust_world.alice_public_bundle,
        &trust_world.downloaded_bob_bundle,
    );

    assert!(
        result.is_err(),
        "wrong safety number unexpectedly verified Bob's device",
    );

    assert!(
        alice_trust_store
            .ensure_expected_device_can_receive_room_key(ExpectedDeviceIdentity::new(
                BOB_USER_ID,
                BOB_DEVICE_ID,
            ))
            .is_err(),
        "device with failed safety-number verification was allowed to receive room key",
    );

    Ok(())
}

#[test]
fn blocked_device_must_not_be_reverified_or_receive_room_key() -> anyhow::Result<()> {
    let _guard = test_lock().lock().unwrap();

    let trust_world = setup_trust_world()?;

    let mut alice_trust_store = TrustStore::load(ALICE_OWNER)?;

    alice_trust_store.verify_or_pin_expected_bundle(
        ExpectedDeviceIdentity::new(BOB_USER_ID, BOB_DEVICE_ID),
        &trust_world.downloaded_bob_bundle,
    )?;

    alice_trust_store
        .block_expected_device(ExpectedDeviceIdentity::new(BOB_USER_ID, BOB_DEVICE_ID))?;

    assert!(
        alice_trust_store
            .ensure_expected_device_can_receive_room_key(ExpectedDeviceIdentity::new(
                BOB_USER_ID,
                BOB_DEVICE_ID,
            ))
            .is_err(),
        "blocked device was allowed to receive room key",
    );

    assert!(
        alice_trust_store
            .mark_expected_device_verified(ExpectedDeviceIdentity::new(BOB_USER_ID, BOB_DEVICE_ID,))
            .is_err(),
        "blocked device was reverified by normal flow",
    );

    Ok(())
}

#[test]
fn key_transparency_placeholder_must_not_be_treated_as_production_verification(
) -> anyhow::Result<()> {
    let _guard = test_lock().lock().unwrap();

    let trust_world = setup_trust_world()?;

    let audit = TrustStore::verify_key_transparency_placeholder(
        ExpectedDeviceIdentity::new(BOB_USER_ID, BOB_DEVICE_ID),
        &trust_world.downloaded_bob_bundle,
    )?;

    assert!(
        !audit.production_ready,
        "placeholder key transparency result must not be production-ready",
    );

    let wrong_expected_identity = TrustStore::verify_key_transparency_placeholder(
        ExpectedDeviceIdentity::new(ALICE_USER_ID, ALICE_DEVICE_ID),
        &trust_world.downloaded_bob_bundle,
    );

    assert!(
        wrong_expected_identity.is_err(),
        "key transparency placeholder accepted wrong expected identity",
    );

    Ok(())
}

#[test]
fn safety_number_must_change_when_identity_keys_change() -> anyhow::Result<()> {
    let _guard = test_lock().lock().unwrap();

    let trust_world = setup_trust_world()?;

    let malicious_replacement_bob = {
        let mut mallory_as_bob = Account::new();
        let mallory_mldsa_identity = MLDSAIdentityKeyPair::new();

        mallory_as_bob.generate_one_time_keys(1);

        let mallory_bob_one_time_key = *mallory_as_bob
            .one_time_keys()
            .values()
            .next()
            .expect("Mallory-as-Bob must have one-time key");

        let mallory_bob_pq_for_bundle = PQKeyPair::new();

        DevicePublicBundle::create(
            BOB_USER_ID,
            BOB_DEVICE_ID,
            &mallory_as_bob,
            &mallory_mldsa_identity,
            mallory_bob_one_time_key,
            &mallory_bob_pq_for_bundle.pk,
        )?
    };

    let original_safety_number = TrustStore::safety_number(
        &trust_world.alice_public_bundle,
        &trust_world.downloaded_bob_bundle,
    );

    let replacement_safety_number =
        TrustStore::safety_number(&trust_world.alice_public_bundle, &malicious_replacement_bob);

    assert_ne!(
        original_safety_number, replacement_safety_number,
        "safety number did not change after Bob's identity keys changed",
    );

    Ok(())
}
