#![cfg(feature = "post-quantum")]

use anyhow::Result;

use safe_e2ee_core::ec_pq_epoch_envelope::EcPqEpochEnvelope;
use safe_e2ee_core::hybrid_envelope::HybridEnvelope;
use safe_e2ee_core::protocol_frame::{CipherSuite, Frame, FrameType, ProtocolVersion};

#[test]
fn canonical_frame_rejects_wrong_frame_type_for_hybrid_envelope() -> Result<()> {
    let hybrid = HybridEnvelope::new_mlkem768(vec![1, 2, 3], vec![10, 20, 30, 40]);

    let legacy_payload = hybrid.to_bytes()?;

    let wrong_frame = Frame::canonical(
        ProtocolVersion::V1,
        FrameType::EcPqEpochEnvelope,
        legacy_payload,
    );

    let wrong_bytes = wrong_frame.to_bytes()?;

    assert!(HybridEnvelope::from_canonical_frame_bytes(&wrong_bytes).is_err());

    Ok(())
}

#[test]
fn canonical_frame_rejects_wrong_protocol_version_for_hybrid_envelope() -> Result<()> {
    let hybrid = HybridEnvelope::new_mlkem768(vec![1, 2, 3], vec![10, 20, 30, 40]);

    let legacy_payload = hybrid.to_bytes()?;

    let wrong_frame = Frame::new(
        ProtocolVersion::V2,
        CipherSuite::MlKem768X25519XChaCha20Poly1305HkdfSha256Ed25519Mldsa44,
        FrameType::HybridEnvelope,
        legacy_payload,
    );

    let wrong_bytes = wrong_frame.to_bytes()?;

    assert!(HybridEnvelope::from_canonical_frame_bytes(&wrong_bytes).is_err());

    Ok(())
}

#[test]
fn canonical_frame_rejects_wrong_frame_type_for_ec_pq_epoch_envelope() -> Result<()> {
    let envelope = EcPqEpochEnvelope::new(7, vec![1, 2, 3], 100, 5, None, vec![10, 20, 30, 40]);

    let legacy_payload = envelope.to_bytes()?;

    let wrong_frame = Frame::canonical(
        ProtocolVersion::V2,
        FrameType::HybridEnvelope,
        legacy_payload,
    );

    let wrong_bytes = wrong_frame.to_bytes()?;

    assert!(EcPqEpochEnvelope::from_canonical_frame_bytes(&wrong_bytes).is_err());

    Ok(())
}

#[test]
fn canonical_frame_rejects_nonzero_reserved_field() -> Result<()> {
    let hybrid = HybridEnvelope::new_mlkem768(vec![1, 2, 3], vec![10, 20, 30, 40]);

    let mut canonical = hybrid.to_canonical_frame_bytes()?;

    // Layout:
    // 0..8   magic
    // 8..10  protocol_version
    // 10..12 cipher_suite
    // 12..14 frame_type
    // 14..16 reserved
    canonical[14] = 1;

    assert!(Frame::from_bytes(&canonical).is_err());
    assert!(HybridEnvelope::from_bytes(&canonical).is_err());

    Ok(())
}

#[test]
fn canonical_frame_rejects_trailing_bytes() -> Result<()> {
    let hybrid = HybridEnvelope::new_mlkem768(vec![1, 2, 3], vec![10, 20, 30, 40]);

    let mut canonical = hybrid.to_canonical_frame_bytes()?;
    canonical.push(0xff);

    assert!(Frame::from_bytes(&canonical).is_err());
    assert!(HybridEnvelope::from_bytes(&canonical).is_err());

    Ok(())
}
