#![cfg(feature = "post-quantum")]

use std::{
    fs,
    io::Write,
    panic::{catch_unwind, AssertUnwindSafe},
    path::{Path, PathBuf},
    sync::{Mutex, MutexGuard, OnceLock},
    time::{SystemTime, UNIX_EPOCH},
};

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
const BOB_DEVICE_ID_2: &str = "BOB_DEVICE_2";

const ALICE_OWNER: &str = "alice";
const BOB_OWNER: &str = "bob";

const ALICE_PREKEY_START: u64 = 1000;
const BOB_PREKEY_START: u64 = 2000;

const PREKEY_COUNT: u64 = 50;

const INITIAL_PLAINTEXT: &[u8] =
    b"production hardening initial: hybrid Olm/SafeMeet Olm-ML-KEM Session Binding setup";

fn test_lock() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

fn lock_test_guard() -> MutexGuard<'static, ()> {
    test_lock()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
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

fn test_key_material_dir() -> PathBuf {
    PathBuf::from("test_key_material")
}

fn unique_temp_path(prefix: &str) -> PathBuf {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system time must be after UNIX_EPOCH")
        .as_nanos();

    std::env::temp_dir().join(format!("{}_{}_{}", prefix, std::process::id(), now))
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> anyhow::Result<()> {
    if dst.exists() {
        fs::remove_dir_all(dst)?;
    }

    fs::create_dir_all(dst)?;

    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let file_type = entry.file_type()?;

        let src_path = entry.path();
        let dst_path = dst.join(entry.file_name());

        if file_type.is_dir() {
            copy_dir_recursive(&src_path, &dst_path)?;
        } else if file_type.is_file() {
            fs::copy(&src_path, &dst_path)?;
        }
    }

    Ok(())
}

fn restore_dir_from_snapshot(snapshot: &Path, dst: &Path) -> anyhow::Result<()> {
    if dst.exists() {
        fs::remove_dir_all(dst)?;
    }

    copy_dir_recursive(snapshot, dst)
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
                "unexpected receiver_prekey_id"
            );

            assert!(
                !update.pq_ciphertext.is_empty(),
                "PQ ciphertext must not be empty"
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
                "expected Decrypted, got Buffered for {:?}",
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

fn setup_device_bundle(user_id: &str, device_id: &str) -> anyhow::Result<DevicePublicBundle> {
    let mut account = Account::new();
    let mldsa_identity = MLDSAIdentityKeyPair::new();
    let pq_keypair = PQKeyPair::new();

    account.generate_one_time_keys(1);

    let one_time_key = *account
        .one_time_keys()
        .values()
        .next()
        .expect("account must have one-time key");

    DevicePublicBundle::create(
        user_id,
        device_id,
        &account,
        &mldsa_identity,
        one_time_key,
        &pq_keypair.pk,
    )
}

#[test]
fn replay_rejects_initial_and_duplicate_normal_message() -> anyhow::Result<()> {
    let _guard = lock_test_guard();

    let mut world = setup_world(2)?;

    let mut initial_replay = ReplayProtectionState::load(BOB_OWNER)?;

    assert!(
        initial_replay
            .reject_if_seen_initial_hybrid_setup(ALICE_DEVICE_ID, &world.initial_hybrid_envelope,)
            .is_err(),
        "initial SafeMeet Olm-ML-KEM Session Binding replay was not rejected"
    );

    let mut initial_inner_replay = ReplayProtectionState::load(BOB_OWNER)?;

    assert!(
        initial_inner_replay
            .reject_if_seen_ec_pq_epoch_envelope(
                ALICE_DEVICE_ID,
                &world.hybrid_session_id,
                &world.initial_inner_envelope,
            )
            .is_err(),
        "initial inner EC-PQ epoch envelope replay was not rejected"
    );

    let plaintext = b"replay vector: normal message must not be accepted twice";

    let (_sent_envelope, olm_message) = encrypt_one(
        &mut world.alice_session,
        &mut world.alice_triple,
        &world.hybrid_session_id,
        plaintext,
    )?;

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
        Err(_) => {}
        Ok(duplicate_envelope_bytes) => {
            let duplicate_envelope = EcPqEpochEnvelope::from_bytes(&duplicate_envelope_bytes)?;

            assert_eq!(
                duplicate_envelope.message_number, received_envelope.message_number,
                "duplicate decrypted to a different message number"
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
fn tampered_ciphertext_must_fail_decrypt_or_parse() -> anyhow::Result<()> {
    let _guard = lock_test_guard();

    let mut world = setup_world(2)?;

    let plaintext = b"tamper vector: modified sparse envelope must not decrypt";

    let (_envelope, envelope_bytes) =
        encrypt_inner_bytes(&mut world.alice_triple, &world.hybrid_session_id, plaintext)?;

    assert!(
        envelope_bytes.len() > 16,
        "envelope unexpectedly too short to tamper"
    );

    let mut corpus = Vec::new();

    let mut tampered_last = envelope_bytes.clone();
    let last_index = tampered_last.len() - 1;
    tampered_last[last_index] ^= 0x01;
    corpus.push(tampered_last);

    let mut tampered_first = envelope_bytes.clone();
    tampered_first[0] ^= 0x80;
    corpus.push(tampered_first);

    let mut truncated = envelope_bytes.clone();
    truncated.truncate(envelope_bytes.len() / 2);
    corpus.push(truncated);

    corpus.push(vec![]);
    corpus.push(vec![0xff; 32]);
    corpus.push(b"not-a-valid-envelope".to_vec());

    for (index, tampered) in corpus.iter().enumerate() {
        let result = catch_unwind(AssertUnwindSafe(|| {
            match EcPqEpochEnvelope::from_bytes(tampered) {
                Err(_) => {}
                Ok(_parsed) => {
                    let decrypt_result = world
                        .bob_triple
                        .decrypt_or_buffer(&world.hybrid_session_id, tampered);

                    match decrypt_result {
                        Err(_) => {}
                        Ok(DecryptResult::Buffered) => {
                            panic!(
                                "tampered envelope {} was buffered instead of rejected",
                                index
                            );
                        }
                        Ok(DecryptResult::Decrypted(plaintext)) => {
                            panic!(
                                "tampered envelope {} decrypted unexpectedly: {:?}",
                                index,
                                String::from_utf8_lossy(&plaintext)
                            );
                        }
                    }
                }
            }
        }));

        assert!(
            result.is_ok(),
            "tampered corpus entry {} caused panic or unsafe accept",
            index
        );
    }

    Ok(())
}

#[test]
fn malicious_bundle_replacement_must_be_rejected_by_tofu() -> anyhow::Result<()> {
    let _guard = lock_test_guard();

    reset_test_key_material_dir()?;
    write_readme()?;

    let real_bob_bundle = setup_device_bundle(BOB_USER_ID, BOB_DEVICE_ID)?;

    real_bob_bundle.verify(BOB_USER_ID, BOB_DEVICE_ID)?;

    let mut alice_trust_store = TrustStore::load(ALICE_OWNER)?;

    alice_trust_store.verify_or_pin_bundle(&real_bob_bundle)?;

    let malicious_bob_bundle = setup_device_bundle(BOB_USER_ID, BOB_DEVICE_ID)?;

    malicious_bob_bundle.verify(BOB_USER_ID, BOB_DEVICE_ID)?;

    assert!(
        alice_trust_store
            .verify_or_pin_bundle(&malicious_bob_bundle)
            .is_err(),
        "TOFU accepted malicious replacement bundle for the same user/device"
    );

    Ok(())
}

#[test]
fn prekey_exhaustion_must_fail_safely() -> anyhow::Result<()> {
    let _guard = lock_test_guard();

    let mut world = setup_world(1)?;

    for offset in 1..PREKEY_COUNT {
        let plaintext = format!("prekey exhaustion message offset {}", offset);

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
        b"this message must fail because peer PQ prekeys are exhausted",
    );

    assert!(
        exhausted_result.is_err(),
        "prekey exhaustion did not fail safely"
    );

    Ok(())
}

#[test]
fn multi_device_trust_should_pin_each_device_independently() -> anyhow::Result<()> {
    let _guard = lock_test_guard();

    reset_test_key_material_dir()?;
    write_readme()?;

    let bob_device_1 = setup_device_bundle(BOB_USER_ID, BOB_DEVICE_ID)?;

    let bob_device_2 = setup_device_bundle(BOB_USER_ID, BOB_DEVICE_ID_2)?;

    bob_device_1.verify(BOB_USER_ID, BOB_DEVICE_ID)?;

    bob_device_2.verify(BOB_USER_ID, BOB_DEVICE_ID_2)?;

    let mut alice_trust_store = TrustStore::load(ALICE_OWNER)?;

    alice_trust_store.verify_or_pin_bundle(&bob_device_1)?;
    alice_trust_store.verify_or_pin_bundle(&bob_device_2)?;

    alice_trust_store.verify_or_pin_bundle(&bob_device_1)?;
    alice_trust_store.verify_or_pin_bundle(&bob_device_2)?;

    let malicious_replacement_device_1 = setup_device_bundle(BOB_USER_ID, BOB_DEVICE_ID)?;

    malicious_replacement_device_1.verify(BOB_USER_ID, BOB_DEVICE_ID)?;

    assert!(
        alice_trust_store
            .verify_or_pin_bundle(&malicious_replacement_device_1)
            .is_err(),
        "TOFU accepted identity replacement for already pinned device"
    );

    alice_trust_store.verify_or_pin_bundle(&bob_device_2)?;

    Ok(())
}
#[test]
fn persistence_code_must_use_atomic_rename_and_fsync() -> anyhow::Result<()> {
    let replay_source = fs::read_to_string("src/state/replay_protection.rs")?;

    let filesystem_store_source = fs::read_to_string("src/test_support/test_file_key_store.rs")?;

    let combined = format!("{}\n{}", replay_source, filesystem_store_source);

    assert!(
        combined.contains("sync_all("),
        "persistence code does not appear to call sync_all/fsync"
    );

    assert!(
        combined.contains("rename(") || combined.contains("fs::rename"),
        "persistence code does not appear to use atomic rename"
    );

    assert!(
        combined.contains(".tmp")
            || combined.contains("temp")
            || combined.contains("partial")
            || combined.contains("write_atomic"),
        "persistence code does not appear to use temp-file/atomic-write pattern"
    );

    Ok(())
}

#[ignore = "production gate: requires rollback-resistant storage; current test-support filesystem may be rollbackable"]
#[test]
fn rollback_filesystem_state_must_not_reenable_seen_message() -> anyhow::Result<()> {
    let _guard = lock_test_guard();

    let mut world = setup_world(2)?;

    let snapshot_before_message = unique_temp_path("pq_snapshot_before_message");

    copy_dir_recursive(&test_key_material_dir(), &snapshot_before_message)?;

    let plaintext = b"rollback vector: replay state must survive filesystem rollback";

    let (envelope, olm_message) = encrypt_one(
        &mut world.alice_session,
        &mut world.alice_triple,
        &world.hybrid_session_id,
        plaintext,
    )?;

    let (_received_envelope, result) = decrypt_one(
        BOB_OWNER,
        ALICE_DEVICE_ID,
        &mut world.bob_session,
        &mut world.bob_triple,
        &world.hybrid_session_id,
        &olm_message,
    )?;

    expect_decrypted(result, plaintext);

    let mut replay_after_record = ReplayProtectionState::load(BOB_OWNER)?;

    assert!(
        replay_after_record
            .reject_if_seen_ec_pq_epoch_envelope(
                ALICE_DEVICE_ID,
                &world.hybrid_session_id,
                &envelope,
            )
            .is_err(),
        "sanity check failed: message was not recorded before rollback"
    );

    restore_dir_from_snapshot(&snapshot_before_message, &test_key_material_dir())?;

    let mut replay_after_rollback = ReplayProtectionState::load(BOB_OWNER)?;

    assert!(
        replay_after_rollback
            .reject_if_seen_ec_pq_epoch_envelope(
                ALICE_DEVICE_ID,
                &world.hybrid_session_id,
                &envelope,
            )
            .is_err(),
        "rollback attack re-enabled a previously seen message"
    );

    let _ = fs::remove_dir_all(snapshot_before_message);

    Ok(())
}

#[ignore = "production gate: replay/session persistence should fail closed or recover safely after partial write"]
#[test]
fn crash_partial_replay_log_write_must_fail_closed_or_preserve_seen_entries() -> anyhow::Result<()>
{
    let _guard = lock_test_guard();

    let world = setup_world(2)?;

    let replay_log_path = test_key_material_dir()
        .join(BOB_OWNER)
        .join("replay_seen.log");

    assert!(
        replay_log_path.exists(),
        "replay_seen.log does not exist at expected path: {:?}",
        replay_log_path
    );

    let mut file = fs::OpenOptions::new().append(true).open(&replay_log_path)?;

    file.write_all(b"PARTIAL_CRASH_RECORD_WITHOUT_DELIMITER")?;
    file.flush()?;

    let load_result = ReplayProtectionState::load(BOB_OWNER);

    match load_result {
        Err(_) => Ok(()),
        Ok(mut replay) => {
            assert!(
                replay
                    .reject_if_seen_ec_pq_epoch_envelope(
                        ALICE_DEVICE_ID,
                        &world.hybrid_session_id,
                        &world.initial_inner_envelope,
                    )
                    .is_err(),
                "known seen entry became acceptable after partial replay-log corruption"
            );

            Ok(())
        }
    }
}

#[test]
fn pending_buffer_cap_must_fail_closed_under_large_future_epoch_dos() -> anyhow::Result<()> {
    let _guard = lock_test_guard();

    let epoch_size = 512;
    let desired_pending_limit = 128usize;

    let mut world = setup_world(epoch_size)?;

    let mut future_epoch_messages: Vec<OlmMessage> = Vec::new();

    for index in 1..epoch_size {
        let plaintext = format!("epoch 0 filler message {}", index);

        let (_envelope, _olm_message) = encrypt_one(
            &mut world.alice_session,
            &mut world.alice_triple,
            &world.hybrid_session_id,
            plaintext.as_bytes(),
        )?;
    }

    let (_opener_envelope, _opener_message) = encrypt_one(
        &mut world.alice_session,
        &mut world.alice_triple,
        &world.hybrid_session_id,
        b"epoch 1 opener intentionally withheld",
    )?;

    for index in 0..(desired_pending_limit + 32) {
        let plaintext = format!("future epoch follower {}", index);

        let (_envelope, olm_message) = encrypt_one(
            &mut world.alice_session,
            &mut world.alice_triple,
            &world.hybrid_session_id,
            plaintext.as_bytes(),
        )?;

        future_epoch_messages.push(olm_message);
    }

    let mut saw_limit_error = false;
    for olm_message in &future_epoch_messages {
        let decrypt_result = decrypt_one(
            BOB_OWNER,
            ALICE_DEVICE_ID,
            &mut world.bob_session,
            &mut world.bob_triple,
            &world.hybrid_session_id,
            olm_message,
        );

        match decrypt_result {
            Ok((_envelope, result)) => {
                expect_buffered(result);
            }
            Err(_) => {
                saw_limit_error = true;
                break;
            }
        }
    }

    assert!(
        saw_limit_error,
        "pending buffer accepted excessive future-epoch messages without failing closed"
    );

    Ok(())
}

fn unique_trust_owner_p1_5(prefix: &str) -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system time must be after UNIX_EPOCH")
        .as_nanos();

    format!("{}-{}-{}", prefix, std::process::id(), now)
}

fn cleanup_trust_owner_p1_5(owner: &str) {
    let _ = fs::remove_dir_all(test_key_material_dir().join(owner));
}

#[test]
fn production_safety_number_verification_marks_device_verified_and_allows_room_key(
) -> anyhow::Result<()> {
    let _guard = lock_test_guard();

    reset_test_key_material_dir()?;
    write_readme()?;

    let owner = unique_trust_owner_p1_5("p1-5-safety-verified");

    let alice_bundle = setup_device_bundle(ALICE_USER_ID, ALICE_DEVICE_ID)?;
    let bob_bundle = setup_device_bundle(BOB_USER_ID, BOB_DEVICE_ID)?;

    let safety_number = TrustStore::expected_safety_number(&alice_bundle, &bob_bundle);

    let mut store = TrustStore::load(&owner)?;

    assert!(
        store
            .ensure_expected_device_can_receive_room_key(ExpectedDeviceIdentity::new(
                BOB_USER_ID,
                BOB_DEVICE_ID,
            ))
            .is_err(),
        "unknown device must not be allowed to receive a room key",
    );

    store.mark_verified_after_safety_number_match(
        ExpectedDeviceIdentity::new(BOB_USER_ID, BOB_DEVICE_ID),
        &safety_number,
        &alice_bundle,
        &bob_bundle,
    )?;

    assert_eq!(
        store.verification_state_for(ExpectedDeviceIdentity::new(BOB_USER_ID, BOB_DEVICE_ID,))?,
        VerificationState::Verified,
    );

    store.ensure_expected_device_can_receive_room_key(ExpectedDeviceIdentity::new(
        BOB_USER_ID,
        BOB_DEVICE_ID,
    ))?;

    cleanup_trust_owner_p1_5(&owner);

    Ok(())
}

#[test]
fn production_safety_number_mismatch_cannot_mark_device_verified() -> anyhow::Result<()> {
    let _guard = lock_test_guard();

    reset_test_key_material_dir()?;
    write_readme()?;

    let owner = unique_trust_owner_p1_5("p1-5-safety-mismatch");

    let alice_bundle = setup_device_bundle(ALICE_USER_ID, ALICE_DEVICE_ID)?;
    let bob_bundle = setup_device_bundle(BOB_USER_ID, BOB_DEVICE_ID)?;

    let mut store = TrustStore::load(&owner)?;

    let result = store.mark_verified_after_safety_number_match(
        ExpectedDeviceIdentity::new(BOB_USER_ID, BOB_DEVICE_ID),
        "0000 0000 0000 0000 0000 0000 0000 0000 0000 0000 0000 0000",
        &alice_bundle,
        &bob_bundle,
    );

    assert!(
        result.is_err(),
        "wrong safety number unexpectedly marked device verified",
    );

    assert!(
        store
            .ensure_expected_device_can_receive_room_key(ExpectedDeviceIdentity::new(
                BOB_USER_ID,
                BOB_DEVICE_ID,
            ))
            .is_err(),
        "device with failed safety-number verification must not receive room key",
    );

    cleanup_trust_owner_p1_5(&owner);

    Ok(())
}

#[test]
fn production_blocked_device_cannot_receive_room_key_or_be_verified_by_normal_flow(
) -> anyhow::Result<()> {
    let _guard = lock_test_guard();

    reset_test_key_material_dir()?;
    write_readme()?;

    let owner = unique_trust_owner_p1_5("p1-5-blocked-device");

    let alice_bundle = setup_device_bundle(ALICE_USER_ID, ALICE_DEVICE_ID)?;
    let bob_bundle = setup_device_bundle(BOB_USER_ID, BOB_DEVICE_ID)?;

    let mut store = TrustStore::load(&owner)?;

    store.verify_or_pin_expected_bundle(
        ExpectedDeviceIdentity::new(BOB_USER_ID, BOB_DEVICE_ID),
        &bob_bundle,
    )?;

    store.block_expected_device(ExpectedDeviceIdentity::new(BOB_USER_ID, BOB_DEVICE_ID))?;

    assert!(
        store
            .ensure_expected_device_can_receive_room_key(ExpectedDeviceIdentity::new(
                BOB_USER_ID,
                BOB_DEVICE_ID,
            ))
            .is_err(),
        "blocked device was allowed to receive room key",
    );

    assert!(
        store
            .mark_expected_device_verified(ExpectedDeviceIdentity::new(BOB_USER_ID, BOB_DEVICE_ID,))
            .is_err(),
        "blocked device was verified by normal verification flow",
    );

    let safety_number = TrustStore::expected_safety_number(&alice_bundle, &bob_bundle);

    assert!(
        store
            .mark_verified_after_safety_number_match(
                ExpectedDeviceIdentity::new(BOB_USER_ID, BOB_DEVICE_ID),
                &safety_number,
                &alice_bundle,
                &bob_bundle,
            )
            .is_err(),
        "blocked device was verified through safety-number flow",
    );

    cleanup_trust_owner_p1_5(&owner);

    Ok(())
}

#[test]
fn production_identity_key_replacement_after_pin_is_rejected() -> anyhow::Result<()> {
    let _guard = lock_test_guard();

    reset_test_key_material_dir()?;
    write_readme()?;

    let owner = unique_trust_owner_p1_5("p1-5-identity-replacement");

    let bob_original = setup_device_bundle(BOB_USER_ID, BOB_DEVICE_ID)?;
    let bob_replacement = setup_device_bundle(BOB_USER_ID, BOB_DEVICE_ID)?;

    let mut store = TrustStore::load(&owner)?;

    store.verify_or_pin_expected_bundle(
        ExpectedDeviceIdentity::new(BOB_USER_ID, BOB_DEVICE_ID),
        &bob_original,
    )?;

    assert!(
        store
            .verify_or_pin_expected_bundle(
                ExpectedDeviceIdentity::new(BOB_USER_ID, BOB_DEVICE_ID),
                &bob_replacement,
            )
            .is_err(),
        "TOFU accepted replacement identity keys for the same user/device",
    );

    cleanup_trust_owner_p1_5(&owner);

    Ok(())
}

#[test]
fn production_key_transparency_placeholder_is_explicitly_not_production_ready() -> anyhow::Result<()>
{
    let _guard = lock_test_guard();

    reset_test_key_material_dir()?;
    write_readme()?;

    let bob_bundle = setup_device_bundle(BOB_USER_ID, BOB_DEVICE_ID)?;

    let audit = TrustStore::verify_key_transparency_placeholder(
        ExpectedDeviceIdentity::new(BOB_USER_ID, BOB_DEVICE_ID),
        &bob_bundle,
    )?;

    assert_eq!(audit.user_id, BOB_USER_ID);
    assert_eq!(audit.device_id, BOB_DEVICE_ID);
    assert!(
        !audit.production_ready,
        "placeholder key transparency check must not claim production readiness",
    );

    assert!(
        TrustStore::verify_key_transparency_placeholder(
            ExpectedDeviceIdentity::new(ALICE_USER_ID, ALICE_DEVICE_ID),
            &bob_bundle,
        )
        .is_err(),
        "key transparency placeholder accepted mismatched expected identity",
    );

    Ok(())
}

#[test]
fn production_tampered_ratchet_ciphertext_does_not_poison_receiver_state() -> anyhow::Result<()> {
    let _guard = lock_test_guard();

    let mut world = setup_world(2)?;

    let plaintext = b"p1.5 tamper must not poison receiver state";

    let (_envelope, envelope_bytes) =
        encrypt_inner_bytes(&mut world.alice_triple, &world.hybrid_session_id, plaintext)?;

    let mut tampered_envelope = EcPqEpochEnvelope::from_bytes(&envelope_bytes)?;

    let last = tampered_envelope
        .aead_ciphertext
        .last_mut()
        .expect("test ciphertext must not be empty");

    *last ^= 0x01;

    let tampered_bytes = tampered_envelope.to_canonical_frame_bytes()?;

    assert!(
        world
            .bob_triple
            .decrypt_or_buffer(&world.hybrid_session_id, &tampered_bytes)
            .is_err(),
        "tampered EC-PQ epoch ratchet ciphertext was accepted",
    );

    let result = world
        .bob_triple
        .decrypt_or_buffer(&world.hybrid_session_id, &envelope_bytes)?;

    expect_decrypted(result, plaintext);

    Ok(())
}

#[test]
fn production_buffered_message_is_not_recorded_as_replay_until_decrypted() -> anyhow::Result<()> {
    let _guard = lock_test_guard();

    let mut world = setup_world(2)?;

    let plaintext_epoch0_follower = b"p1.5 epoch 0 follower";
    let plaintext_epoch1_opener = b"p1.5 epoch 1 opener";
    let plaintext_epoch1_future = b"p1.5 epoch 1 follower delivered before opener";

    let (_epoch0_follower_envelope, epoch0_follower_bytes) = encrypt_inner_bytes(
        &mut world.alice_triple,
        &world.hybrid_session_id,
        plaintext_epoch0_follower,
    )?;

    let (_epoch1_opener_envelope, epoch1_opener_bytes) = encrypt_inner_bytes(
        &mut world.alice_triple,
        &world.hybrid_session_id,
        plaintext_epoch1_opener,
    )?;

    let (future_envelope, future_envelope_bytes) = encrypt_inner_bytes(
        &mut world.alice_triple,
        &world.hybrid_session_id,
        plaintext_epoch1_future,
    )?;

    let replay_before_buffer = ReplayProtectionState::load(BOB_OWNER)?;

    replay_before_buffer.reject_if_seen_ec_pq_epoch_envelope(
        ALICE_DEVICE_ID,
        &world.hybrid_session_id,
        &future_envelope,
    )?;

    let buffered = world
        .bob_triple
        .decrypt_or_buffer(&world.hybrid_session_id, &future_envelope_bytes)?;

    expect_buffered(buffered);

    let replay_after_buffer = ReplayProtectionState::load(BOB_OWNER)?;

    replay_after_buffer.reject_if_seen_ec_pq_epoch_envelope(
        ALICE_DEVICE_ID,
        &world.hybrid_session_id,
        &future_envelope,
    )?;

    let epoch0_result = world
        .bob_triple
        .decrypt_or_buffer(&world.hybrid_session_id, &epoch0_follower_bytes)?;

    expect_decrypted(epoch0_result, plaintext_epoch0_follower);

    let opener_result = world
        .bob_triple
        .decrypt_or_buffer(&world.hybrid_session_id, &epoch1_opener_bytes)?;

    expect_decrypted(opener_result, plaintext_epoch1_opener);

    let pending = world
        .bob_triple
        .try_decrypt_pending_with_envelopes(&world.hybrid_session_id)?;

    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].plaintext.as_slice(), plaintext_epoch1_future);

    let mut replay_after_success = ReplayProtectionState::load(BOB_OWNER)?;

    replay_after_success.record_ec_pq_epoch_envelope(
        ALICE_DEVICE_ID,
        &world.hybrid_session_id,
        &pending[0].envelope,
    )?;

    assert!(
        replay_after_success
            .reject_if_seen_ec_pq_epoch_envelope(
                ALICE_DEVICE_ID,
                &world.hybrid_session_id,
                &pending[0].envelope,
            )
            .is_err(),
        "successfully decrypted pending message was not recorded as replay",
    );

    Ok(())
}
