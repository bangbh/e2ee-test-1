#![cfg(feature = "mlkem-pqcrypto")]

mod common;
use common::e2ee_test_world::*;

fn create_initial_hybrid_envelope() -> Result<(
    ProductionE2eeContext,
    DevicePrivateMaterial,
    DevicePrivateMaterial,
    String,
    safe_e2ee_core::hybrid_olm_mlkem::HybridOlmMlKemOutboundSetup,
    Vec<u8>,
)> {
    let e2ee = ProductionE2eeContext::new();
    let alice = create_device(ALICE_USER_ID, ALICE_DEVICE_ID)?;
    let bob = create_device(BOB_USER_ID, BOB_DEVICE_ID)?;

    let alice_session = alice.account.create_outbound_session(
        SessionConfig::version_1(),
        bob.bundle.curve25519_key,
        bob.bundle.one_time_key,
    )?;
    let classical_session_id = alice_session.session_id();

    let setup = e2ee.create_outbound_olm_mlkem_setup(
        &classical_session_id,
        ExpectedDeviceIdentity::new(ALICE_USER_ID, ALICE_DEVICE_ID),
        &alice.bundle,
        ExpectedDeviceIdentity::new(BOB_USER_ID, BOB_DEVICE_ID),
        &bob.bundle,
    )?;

    assert!(
        setup.hybrid_session_id.starts_with("safemeet-olm-mlkem768-v2:"),
        "production setup must derive a SafeMeet Olm-ML-KEM Session Binding hybrid session id, not reuse a classical-only Olm id"
    );
    assert_ne!(setup.hybrid_session_id, classical_session_id);

    let envelope = e2ee.seal_initial_payload(
        &setup,
        &classical_session_id,
        ExpectedDeviceIdentity::new(ALICE_USER_ID, ALICE_DEVICE_ID),
        &alice.bundle,
        ExpectedDeviceIdentity::new(BOB_USER_ID, BOB_DEVICE_ID),
        &bob.bundle,
        b"handshake downgrade negative vector",
    )?;

    Ok((e2ee, alice, bob, classical_session_id, setup, envelope))
}

#[test]
fn pq_prekey_claim_missing_inventory_fails_closed_instead_of_falling_back() -> Result<()> {
    let mut server = MockCiphertextOnlyServer::new();

    let bob = create_device(BOB_USER_ID, BOB_DEVICE_ID)?;
    server.publish_device_bundle(bob.bundle);

    assert!(server
        .claim_pq_epoch_prekeys(BOB_USER_ID, BOB_DEVICE_ID, 1)
        .is_err());

    Ok(())
}

#[test]
fn pq_prekey_claim_exhaustion_is_not_silently_reused() -> Result<()> {
    let mut server = MockCiphertextOnlyServer::new();

    let (bob_public_pq_prekeys, _bob_private_pq_prekeys) =
        generate_pq_epoch_prekeys(BOB_PQ_PREKEY_START, 1);

    server.upload_pq_epoch_prekeys(BOB_USER_ID, BOB_DEVICE_ID, bob_public_pq_prekeys);

    assert_eq!(
        server
            .claim_pq_epoch_prekeys(BOB_USER_ID, BOB_DEVICE_ID, 1)?
            .len(),
        1
    );
    assert!(server
        .claim_pq_epoch_prekeys(BOB_USER_ID, BOB_DEVICE_ID, 1)
        .is_err());

    Ok(())
}

#[test]
fn outbound_olm_mlkem_setup_rejects_responder_bundle_substitution() -> Result<()> {
    let e2ee = ProductionE2eeContext::new();

    let alice = create_device(ALICE_USER_ID, ALICE_DEVICE_ID)?;
    let mallory = create_device(MALLORY_USER_ID, MALLORY_DEVICE_ID)?;

    assert!(e2ee
        .create_outbound_olm_mlkem_setup(
            "classical-olm-session",
            ExpectedDeviceIdentity::new(ALICE_USER_ID, ALICE_DEVICE_ID),
            &alice.bundle,
            ExpectedDeviceIdentity::new(BOB_USER_ID, BOB_DEVICE_ID),
            &mallory.bundle,
        )
        .is_err());

    Ok(())
}

#[test]
fn outbound_olm_mlkem_setup_rejects_initiator_bundle_substitution() -> Result<()> {
    let e2ee = ProductionE2eeContext::new();

    let mallory = create_device(MALLORY_USER_ID, MALLORY_DEVICE_ID)?;
    let bob = create_device(BOB_USER_ID, BOB_DEVICE_ID)?;

    assert!(e2ee
        .create_outbound_olm_mlkem_setup(
            "classical-olm-session",
            ExpectedDeviceIdentity::new(ALICE_USER_ID, ALICE_DEVICE_ID),
            &mallory.bundle,
            ExpectedDeviceIdentity::new(BOB_USER_ID, BOB_DEVICE_ID),
            &bob.bundle,
        )
        .is_err());

    Ok(())
}

#[test]
fn initial_hybrid_open_rejects_wrong_classical_session_id() -> Result<()> {
    let (e2ee, alice, bob, classical_session_id, _setup, envelope) =
        create_initial_hybrid_envelope()?;

    let attacker_session_id = format!("{classical_session_id}-downgraded-or-rebound");

    assert!(open_initial_with_fresh_replay(
        "sprint1-initial-open",
        e2ee,
        ALICE_DEVICE_ID,
        &attacker_session_id,
        ExpectedDeviceIdentity::new(ALICE_USER_ID, ALICE_DEVICE_ID),
        &alice.bundle,
        ExpectedDeviceIdentity::new(BOB_USER_ID, BOB_DEVICE_ID),
        &bob.bundle,
        &bob.bundle_pq_keypair,
        &envelope,
    )
    .is_err());

    Ok(())
}

#[test]
fn initial_hybrid_open_rejects_wrong_responder_pq_private_key() -> Result<()> {
    let (e2ee, alice, bob, classical_session_id, _setup, envelope) =
        create_initial_hybrid_envelope()?;
    let mallory = create_device(MALLORY_USER_ID, MALLORY_DEVICE_ID)?;

    assert!(open_initial_with_fresh_replay(
        "sprint1-initial-open",
        e2ee,
        ALICE_DEVICE_ID,
        &classical_session_id,
        ExpectedDeviceIdentity::new(ALICE_USER_ID, ALICE_DEVICE_ID),
        &alice.bundle,
        ExpectedDeviceIdentity::new(BOB_USER_ID, BOB_DEVICE_ID),
        &bob.bundle,
        &mallory.bundle_pq_keypair,
        &envelope,
    )
    .is_err());

    Ok(())
}

#[test]
fn initial_hybrid_open_rejects_same_identity_responder_key_replacement() -> Result<()> {
    let (e2ee, alice, bob, classical_session_id, _setup, envelope) =
        create_initial_hybrid_envelope()?;
    let bob_replacement = create_device(BOB_USER_ID, BOB_DEVICE_ID)?;

    assert!(open_initial_with_fresh_replay(
        "sprint1-initial-open",
        e2ee,
        ALICE_DEVICE_ID,
        &classical_session_id,
        ExpectedDeviceIdentity::new(ALICE_USER_ID, ALICE_DEVICE_ID),
        &alice.bundle,
        ExpectedDeviceIdentity::new(BOB_USER_ID, BOB_DEVICE_ID),
        &bob_replacement.bundle,
        &bob.bundle_pq_keypair,
        &envelope,
    )
    .is_err());

    Ok(())
}

#[test]
fn initial_hybrid_open_rejects_same_identity_initiator_key_replacement() -> Result<()> {
    let (e2ee, _alice, bob, classical_session_id, _setup, envelope) =
        create_initial_hybrid_envelope()?;
    let alice_replacement = create_device(ALICE_USER_ID, ALICE_DEVICE_ID)?;

    assert!(open_initial_with_fresh_replay(
        "sprint1-initial-open",
        e2ee,
        ALICE_DEVICE_ID,
        &classical_session_id,
        ExpectedDeviceIdentity::new(ALICE_USER_ID, ALICE_DEVICE_ID),
        &alice_replacement.bundle,
        ExpectedDeviceIdentity::new(BOB_USER_ID, BOB_DEVICE_ID),
        &bob.bundle,
        &bob.bundle_pq_keypair,
        &envelope,
    )
    .is_err());

    Ok(())
}

#[test]
fn initial_hybrid_open_rejects_expected_identity_rebinding() -> Result<()> {
    let (e2ee, alice, bob, classical_session_id, _setup, envelope) =
        create_initial_hybrid_envelope()?;

    assert!(open_initial_with_fresh_replay(
        "sprint1-initial-open",
        e2ee,
        ALICE_DEVICE_ID,
        &classical_session_id,
        ExpectedDeviceIdentity::new(MALLORY_USER_ID, ALICE_DEVICE_ID),
        &alice.bundle,
        ExpectedDeviceIdentity::new(BOB_USER_ID, BOB_DEVICE_ID),
        &bob.bundle,
        &bob.bundle_pq_keypair,
        &envelope,
    )
    .is_err());

    assert!(open_initial_with_fresh_replay(
        "sprint1-initial-open",
        e2ee,
        ALICE_DEVICE_ID,
        &classical_session_id,
        ExpectedDeviceIdentity::new(ALICE_USER_ID, ALICE_DEVICE_ID),
        &alice.bundle,
        ExpectedDeviceIdentity::new(MALLORY_USER_ID, BOB_DEVICE_ID),
        &bob.bundle,
        &bob.bundle_pq_keypair,
        &envelope,
    )
    .is_err());

    Ok(())
}
