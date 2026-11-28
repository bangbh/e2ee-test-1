#![cfg(feature = "mlkem-pqcrypto")]

mod common;

use anyhow::Result;

use common::e2ee_test_world::{expect_plaintext, AliceBobWorld};
use safe_e2ee_core::ec_pq_epoch_envelope::{
    EcPqEpochEnvelope, EC_PQ_EPOCH_CANONICAL_PROTOCOL_VERSION, EC_PQ_EPOCH_STRUCTURAL_VERSION,
};
use safe_e2ee_core::protocol_frame::{Frame, FrameType, ProtocolVersion};

#[test]
fn sprint2_hkdf_v2_roundtrip_uses_v2_frame_and_v1_structural_payload() -> Result<()> {
    let mut world = AliceBobWorld::setup()?;
    let plaintext = b"Sprint 2 HKDF v2 roundtrip";

    let (envelope, olm_message) = world.alice_encrypt_to_bob(plaintext)?;

    // The structural payload layout is unchanged, preserving the existing
    // parser vectors. The outer protocol version identifies the new HKDF
    // message-key semantics.
    assert_eq!(envelope.version, EC_PQ_EPOCH_STRUCTURAL_VERSION);

    let canonical = envelope.to_canonical_frame_bytes()?;
    let frame = Frame::from_bytes(&canonical)?;

    assert_eq!(
        frame.protocol_version,
        EC_PQ_EPOCH_CANONICAL_PROTOCOL_VERSION
    );
    assert_eq!(frame.frame_type, FrameType::EcPqEpochEnvelope);
    assert_eq!(frame.payload.first(), Some(&EC_PQ_EPOCH_STRUCTURAL_VERSION));
    assert_eq!(frame.payload, envelope.to_bytes()?);

    let received = world.bob_receive_from_alice(&olm_message)?;
    expect_plaintext(received, plaintext);

    Ok(())
}

#[test]
fn sprint2_rejects_v1_canonical_triple_frame() -> Result<()> {
    let envelope = EcPqEpochEnvelope::new(7, vec![1; 32], 2, 3, None, vec![9, 8, 7]);

    let old_frame = Frame::canonical(
        ProtocolVersion::V1,
        FrameType::EcPqEpochEnvelope,
        envelope.to_bytes()?,
    );

    assert!(EcPqEpochEnvelope::from_canonical_frame_bytes(&old_frame.to_bytes()?).is_err());

    Ok(())
}
