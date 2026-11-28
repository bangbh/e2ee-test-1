use anyhow::Result;

use safe_e2ee_core::e2ee_secret_store::{E2eeSecretRecordType, SecretBytes};
use safe_e2ee_core::e2ee_state_envelope::{
    decode_versioned_e2ee_state_envelope, e2ee_state_payload_sha256,
    encode_versioned_e2ee_state_envelope, inspect_versioned_e2ee_state_envelope,
    E2eeStateEnvelopeContext, E2EE_STATE_ENVELOPE_MAGIC,
};
use safe_e2ee_core::production::prelude::ProductionE2eeContext;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn context() -> E2eeStateEnvelopeContext {
    E2eeStateEnvelopeContext::new(
        "@alice:example.org",
        "ALICE_PHONE",
        E2eeSecretRecordType::VerifiedRoomState,
        "room/!p3:example.org/verified_state",
        7,
        42,
    )
}

#[test]
fn p3_versioned_state_envelope_round_trips_and_binds_context() -> Result<()> {
    let context = context();
    let payload = SecretBytes::new(b"serialized verified room state v7".to_vec());

    let envelope = encode_versioned_e2ee_state_envelope(&context, payload.clone())?;
    assert!(envelope.as_slice().starts_with(E2EE_STATE_ENVELOPE_MAGIC));

    let opened = decode_versioned_e2ee_state_envelope(&context, envelope.as_slice())?;
    assert_eq!(opened.context, context);
    assert_eq!(opened.payload().as_slice(), payload.as_slice());
    assert_eq!(
        opened.payload_sha256,
        e2ee_state_payload_sha256(payload.as_slice())
    );

    Ok(())
}

#[test]
fn p3_versioned_state_envelope_rejects_wrong_context() -> Result<()> {
    let context = context();
    let envelope = encode_versioned_e2ee_state_envelope(&context, b"state".as_slice())?;

    let wrong_context = E2eeStateEnvelopeContext::new(
        "@alice:example.org",
        "ALICE_PHONE",
        E2eeSecretRecordType::VerifiedRoomState,
        "room/!other:example.org/verified_state",
        7,
        42,
    );

    assert!(decode_versioned_e2ee_state_envelope(&wrong_context, envelope.as_slice()).is_err());

    Ok(())
}

#[test]
fn p3_versioned_state_envelope_rejects_payload_tampering() -> Result<()> {
    let context = context();
    let envelope = encode_versioned_e2ee_state_envelope(&context, b"state".as_slice())?;
    let mut tampered = envelope.as_slice().to_vec();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;

    assert!(decode_versioned_e2ee_state_envelope(&context, &tampered).is_err());
    assert!(inspect_versioned_e2ee_state_envelope(&tampered).is_err());

    Ok(())
}

#[test]
fn p3_production_context_exposes_versioned_state_envelope_wrappers() -> Result<()> {
    let e2ee = ProductionE2eeContext::new();
    let context = context();
    let envelope =
        e2ee.encode_versioned_state_envelope(&context, b"state-via-wrapper".as_slice())?;
    let opened = e2ee.decode_versioned_state_envelope(&context, envelope.as_slice())?;

    assert_eq!(opened.context, context);
    assert_eq!(opened.payload().as_slice(), &b"state-via-wrapper"[..]);

    Ok(())
}

#[test]
fn p3_versioned_state_envelope_matches_stable_test_vector() -> Result<()> {
    let context = context();
    let envelope = encode_versioned_e2ee_state_envelope(
        &context,
        b"serialized verified room state v7".as_slice(),
    )?;

    assert_eq!(
        hex(envelope.as_slice()),
        "4d5051535441544501001200000040616c6963653a6578616d706c652e6f72670b000000414c4943455f50484f4e451300000076657269666965645f726f6f6d5f737461746523000000726f6f6d2f2170333a6578616d706c652e6f72672f76657269666965645f737461746507000000000000002a00000000000000cf10eb34012329c55166053505143c2a553ae8d64c527c78cda6f93a7a0532cb2100000073657269616c697a656420766572696669656420726f6f6d207374617465207637"
    );

    Ok(())
}
