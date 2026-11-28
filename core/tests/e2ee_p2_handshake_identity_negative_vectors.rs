#![cfg(feature = "mlkem-pqcrypto")]

mod common;
use common::e2ee_test_world::*;

use safe_e2ee_core::{
    hybrid_envelope::HybridEnvelope,
    hybrid_olm_mlkem::HybridOlmMlKemOutboundSetup,
    protocol_frame::{Frame, FrameType, ProtocolVersion},
};

fn create_initial_hybrid_envelope() -> Result<(
    ProductionE2eeContext,
    DevicePrivateMaterial,
    DevicePrivateMaterial,
    String,
    HybridOlmMlKemOutboundSetup,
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

    let envelope = e2ee.seal_initial_payload(
        &setup,
        &classical_session_id,
        ExpectedDeviceIdentity::new(ALICE_USER_ID, ALICE_DEVICE_ID),
        &alice.bundle,
        ExpectedDeviceIdentity::new(BOB_USER_ID, BOB_DEVICE_ID),
        &bob.bundle,
        b"handshake identity negative vector",
    )?;

    Ok((e2ee, alice, bob, classical_session_id, setup, envelope))
}

fn assert_open_rejects(
    e2ee: ProductionE2eeContext,
    alice: &DevicePrivateMaterial,
    bob: &DevicePrivateMaterial,
    classical_session_id: &str,
    envelope: &[u8],
) {
    assert!(open_initial_with_fresh_replay(
        "sprint1-initial-open",
        e2ee,
        ALICE_DEVICE_ID,
        classical_session_id,
        ExpectedDeviceIdentity::new(ALICE_USER_ID, ALICE_DEVICE_ID),
        &alice.bundle,
        ExpectedDeviceIdentity::new(BOB_USER_ID, BOB_DEVICE_ID),
        &bob.bundle,
        &bob.bundle_pq_keypair,
        envelope,
    )
    .is_err());
}

#[test]
fn outbound_setup_rejects_wrong_expected_responder_device_id() -> Result<()> {
    let e2ee = ProductionE2eeContext::new();
    let alice = create_device(ALICE_USER_ID, ALICE_DEVICE_ID)?;
    let bob = create_device(BOB_USER_ID, BOB_DEVICE_ID)?;

    assert!(e2ee
        .create_outbound_olm_mlkem_setup(
            "classical-olm-session",
            ExpectedDeviceIdentity::new(ALICE_USER_ID, ALICE_DEVICE_ID),
            &alice.bundle,
            ExpectedDeviceIdentity::new(BOB_USER_ID, MALLORY_DEVICE_ID),
            &bob.bundle,
        )
        .is_err());

    Ok(())
}

#[test]
fn outbound_setup_rejects_wrong_expected_initiator_device_id() -> Result<()> {
    let e2ee = ProductionE2eeContext::new();
    let alice = create_device(ALICE_USER_ID, ALICE_DEVICE_ID)?;
    let bob = create_device(BOB_USER_ID, BOB_DEVICE_ID)?;

    assert!(e2ee
        .create_outbound_olm_mlkem_setup(
            "classical-olm-session",
            ExpectedDeviceIdentity::new(ALICE_USER_ID, MALLORY_DEVICE_ID),
            &alice.bundle,
            ExpectedDeviceIdentity::new(BOB_USER_ID, BOB_DEVICE_ID),
            &bob.bundle,
        )
        .is_err());

    Ok(())
}

#[test]
fn outbound_setup_rejects_missing_or_empty_signed_pq_prekey_bundle() -> Result<()> {
    let e2ee = ProductionE2eeContext::new();
    let alice = create_device(ALICE_USER_ID, ALICE_DEVICE_ID)?;
    let mut bob = create_device(BOB_USER_ID, BOB_DEVICE_ID)?;

    bob.bundle.signed_pq_key_bundle_bytes.clear();

    assert!(e2ee
        .create_outbound_olm_mlkem_setup(
            "classical-olm-session",
            ExpectedDeviceIdentity::new(ALICE_USER_ID, ALICE_DEVICE_ID),
            &alice.bundle,
            ExpectedDeviceIdentity::new(BOB_USER_ID, BOB_DEVICE_ID),
            &bob.bundle,
        )
        .is_err());

    Ok(())
}

#[test]
fn outbound_setup_rejects_tampered_signed_pq_prekey_bundle() -> Result<()> {
    let e2ee = ProductionE2eeContext::new();
    let alice = create_device(ALICE_USER_ID, ALICE_DEVICE_ID)?;
    let mut bob = create_device(BOB_USER_ID, BOB_DEVICE_ID)?;

    let last = bob
        .bundle
        .signed_pq_key_bundle_bytes
        .last_mut()
        .expect("test device must contain a signed PQ key bundle");
    *last ^= 0x01;

    assert!(e2ee
        .create_outbound_olm_mlkem_setup(
            "classical-olm-session",
            ExpectedDeviceIdentity::new(ALICE_USER_ID, ALICE_DEVICE_ID),
            &alice.bundle,
            ExpectedDeviceIdentity::new(BOB_USER_ID, BOB_DEVICE_ID),
            &bob.bundle,
        )
        .is_err());

    Ok(())
}

#[test]
fn outbound_setup_rejects_classical_curve25519_identity_key_substitution() -> Result<()> {
    let e2ee = ProductionE2eeContext::new();
    let alice = create_device(ALICE_USER_ID, ALICE_DEVICE_ID)?;
    let mut bob = create_device(BOB_USER_ID, BOB_DEVICE_ID)?;
    let mallory = create_device(MALLORY_USER_ID, MALLORY_DEVICE_ID)?;

    bob.bundle.curve25519_key = mallory.bundle.curve25519_key;

    assert!(e2ee
        .create_outbound_olm_mlkem_setup(
            "classical-olm-session",
            ExpectedDeviceIdentity::new(ALICE_USER_ID, ALICE_DEVICE_ID),
            &alice.bundle,
            ExpectedDeviceIdentity::new(BOB_USER_ID, BOB_DEVICE_ID),
            &bob.bundle,
        )
        .is_err());

    Ok(())
}

#[test]
fn outbound_setup_rejects_classical_one_time_key_substitution() -> Result<()> {
    let e2ee = ProductionE2eeContext::new();
    let alice = create_device(ALICE_USER_ID, ALICE_DEVICE_ID)?;
    let mut bob = create_device(BOB_USER_ID, BOB_DEVICE_ID)?;
    let mallory = create_device(MALLORY_USER_ID, MALLORY_DEVICE_ID)?;

    bob.bundle.one_time_key = mallory.bundle.one_time_key;

    assert!(e2ee
        .create_outbound_olm_mlkem_setup(
            "classical-olm-session",
            ExpectedDeviceIdentity::new(ALICE_USER_ID, ALICE_DEVICE_ID),
            &alice.bundle,
            ExpectedDeviceIdentity::new(BOB_USER_ID, BOB_DEVICE_ID),
            &bob.bundle,
        )
        .is_err());

    Ok(())
}

#[test]
fn initial_open_rejects_unsupported_pq_algorithm_without_plaintext() -> Result<()> {
    let (e2ee, alice, bob, classical_session_id, _setup, envelope) =
        create_initial_hybrid_envelope()?;

    let hybrid = HybridEnvelope::from_canonical_frame_bytes(&envelope)?;
    let mut legacy_payload = hybrid.to_bytes()?;
    legacy_payload[1] = 0xff;

    let downgraded = Frame::canonical(
        ProtocolVersion::V1,
        FrameType::HybridEnvelope,
        legacy_payload,
    )
    .to_bytes()?;

    assert_open_rejects(e2ee, &alice, &bob, &classical_session_id, &downgraded);

    Ok(())
}

#[test]
fn initial_open_rejects_tampered_pq_ciphertext() -> Result<()> {
    let (e2ee, alice, bob, classical_session_id, _setup, envelope) =
        create_initial_hybrid_envelope()?;

    let mut hybrid = HybridEnvelope::from_canonical_frame_bytes(&envelope)?;
    let first = hybrid
        .pq_ciphertext
        .first_mut()
        .expect("SafeMeet Olm-ML-KEM Session Binding setup must produce a KEM ciphertext");
    *first ^= 0x01;
    let tampered = hybrid.to_canonical_frame_bytes()?;

    assert_open_rejects(e2ee, &alice, &bob, &classical_session_id, &tampered);

    Ok(())
}

#[test]
fn initial_open_rejects_truncated_pq_ciphertext() -> Result<()> {
    let (e2ee, alice, bob, classical_session_id, _setup, envelope) =
        create_initial_hybrid_envelope()?;

    let mut hybrid = HybridEnvelope::from_canonical_frame_bytes(&envelope)?;
    hybrid.pq_ciphertext.truncate(16);
    let truncated = hybrid.to_canonical_frame_bytes()?;

    assert_open_rejects(e2ee, &alice, &bob, &classical_session_id, &truncated);

    Ok(())
}

#[test]
fn initial_open_rejects_tampered_initial_payload_ciphertext() -> Result<()> {
    let (e2ee, alice, bob, classical_session_id, _setup, envelope) =
        create_initial_hybrid_envelope()?;

    let mut hybrid = HybridEnvelope::from_canonical_frame_bytes(&envelope)?;
    let last = hybrid
        .aead_ciphertext
        .last_mut()
        .expect("initial payload ciphertext must not be empty");
    *last ^= 0x01;
    let tampered = hybrid.to_canonical_frame_bytes()?;

    assert_open_rejects(e2ee, &alice, &bob, &classical_session_id, &tampered);

    Ok(())
}

#[test]
fn initial_open_rejects_legacy_hybrid_envelope_payload_in_production() -> Result<()> {
    let (e2ee, alice, bob, classical_session_id, _setup, envelope) =
        create_initial_hybrid_envelope()?;

    let legacy_payload = HybridEnvelope::from_canonical_frame_bytes(&envelope)?.to_bytes()?;

    assert_open_rejects(e2ee, &alice, &bob, &classical_session_id, &legacy_payload);

    Ok(())
}

#[test]
fn failed_initial_open_does_not_return_inbound_session_material() -> Result<()> {
    let (e2ee, alice, bob, classical_session_id, _setup, envelope) =
        create_initial_hybrid_envelope()?;

    let attacker_session_id = format!("{classical_session_id}:downgrade-attempt");
    let open_result = open_initial_with_fresh_replay(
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
    );

    assert!(open_result.is_err());

    Ok(())
}

#[test]
fn successful_initial_open_still_roundtrips_expected_plaintext() -> Result<()> {
    let (e2ee, alice, bob, classical_session_id, _setup, envelope) =
        create_initial_hybrid_envelope()?;

    let opened = open_initial_with_fresh_replay(
        "sprint1-initial-open",
        e2ee,
        ALICE_DEVICE_ID,
        &classical_session_id,
        ExpectedDeviceIdentity::new(ALICE_USER_ID, ALICE_DEVICE_ID),
        &alice.bundle,
        ExpectedDeviceIdentity::new(BOB_USER_ID, BOB_DEVICE_ID),
        &bob.bundle,
        &bob.bundle_pq_keypair,
        &envelope,
    )?;

    assert_eq!(opened.plaintext, b"handshake identity negative vector");
    assert!(opened
        .hybrid_session_id
        .starts_with("safemeet-olm-mlkem768-v2:"));
    assert_ne!(opened.hybrid_session_id, classical_session_id);

    Ok(())
}
