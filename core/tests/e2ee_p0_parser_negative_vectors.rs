#![cfg(feature = "mlkem-pqcrypto")]

//! P0 — Parser / malformed-envelope negative vectors.
//!
//! These tests exercise the production receive boundary, not just the happy
//! path. A malicious server/network can send arbitrary bytes, truncated frames,
//! legacy payloads, or canonical frames with mutated payload/header bytes. The
//! E2EE invariant is fail-closed: no panic, no plaintext exposure, and no valid
//! state commit for malformed input.

mod common;
use common::e2ee_test_world::*;

use safe_e2ee_core::{
    hybrid_envelope::HybridEnvelope,
    protocol_frame::{Frame, FrameType, ProtocolVersion},
    room_session::{RoomInboundSession, RoomMessageEnvelope},
};
use std::panic::{catch_unwind, AssertUnwindSafe};

fn assert_no_parser_panic<F>(label: &str, f: F)
where
    F: FnOnce(),
{
    let result = catch_unwind(AssertUnwindSafe(f));
    assert!(result.is_ok(), "{label} panicked");
}

#[test]
fn sparse_triple_rejects_empty_truncated_and_legacy_payloads_on_production_path() -> Result<()> {
    let mut world = AliceBobWorld::setup()?;

    let canonical = world.alice_triple.encrypt_next(
        &world.hybrid_session_id,
        b"parser negative EC-PQ epoch ratchet",
    )?;

    assert!(EcPqEpochEnvelope::from_canonical_frame_bytes(&[]).is_err());

    // SERVER/ATTACKER: send every possible prefix of a valid frame.
    // CLIENT E2EE: all truncated forms must fail before plaintext/state commit.
    for len in 0..canonical.len() {
        let truncated = &canonical[..len];
        assert!(
            EcPqEpochEnvelope::from_canonical_frame_bytes(truncated).is_err(),
            "truncated EC-PQ epoch ratchet frame of len {len} parsed successfully"
        );

        let mut tx = InMemoryE2eeStateTransaction::new();
        assert!(
            world
                .e2ee
                .decrypt_ec_pq_epoch_message_transactional(
                    &mut world.bob_triple,
                    &mut world.bob_replay,
                    &mut tx,
                    BOB_USER_ID,
                    BOB_DEVICE_ID,
                    ALICE_DEVICE_ID,
                    &world.hybrid_session_id,
                    truncated,
                )
                .is_err(),
            "truncated EC-PQ epoch ratchet frame of len {len} reached decrypt success"
        );
    }

    // SERVER/ATTACKER: downgrade from canonical MPQFRAME to legacy payload.
    // CLIENT E2EE: production strict path must reject legacy payloads.
    let parsed = EcPqEpochEnvelope::from_canonical_frame_bytes(&canonical)?;
    let legacy_payload = parsed.to_bytes()?;
    assert!(EcPqEpochEnvelope::from_canonical_frame_bytes(&legacy_payload).is_err());

    let mut tx = InMemoryE2eeStateTransaction::new();
    assert!(world
        .e2ee
        .decrypt_ec_pq_epoch_message_transactional(
            &mut world.bob_triple,
            &mut world.bob_replay,
            &mut tx,
            BOB_USER_ID,
            BOB_DEVICE_ID,
            ALICE_DEVICE_ID,
            &world.hybrid_session_id,
            &legacy_payload,
        )
        .is_err());

    Ok(())
}

#[test]
fn mutated_sparse_triple_frames_never_panic_or_expose_plaintext() -> Result<()> {
    let mut world = AliceBobWorld::setup()?;

    let canonical = world.alice_triple.encrypt_next(
        &world.hybrid_session_id,
        b"bitflip EC-PQ epoch ratchet target",
    )?;

    for index in 0..canonical.len() {
        let mut mutated = canonical.clone();
        mutated[index] ^= 0xa5;

        let result = catch_unwind(AssertUnwindSafe(|| {
            let mut tx = InMemoryE2eeStateTransaction::new();
            world.e2ee.decrypt_ec_pq_epoch_message_transactional(
                &mut world.bob_triple,
                &mut world.bob_replay,
                &mut tx,
                BOB_USER_ID,
                BOB_DEVICE_ID,
                ALICE_DEVICE_ID,
                &world.hybrid_session_id,
                &mutated,
            )
        }));

        assert!(
            result.is_ok(),
            "EC-PQ epoch ratchet parser/decrypt panicked at byte {index}"
        );
        if let Ok(decrypt_result) = result.unwrap() {
            assert!(
                decrypt_result.plaintext().is_none(),
                "mutated EC-PQ epoch ratchet frame at byte {index} exposed plaintext"
            );
        }
    }

    Ok(())
}

#[test]
fn room_message_rejects_empty_truncated_and_legacy_payloads_on_canonical_path() -> Result<()> {
    let mut room_outbound = RoomOutboundSession::new(
        "!p0-parser-room-message:example.org",
        ALICE_USER_ID,
        ALICE_DEVICE_ID,
    );
    let message = room_outbound.encrypt_next(b"room parser negative target")?;
    let canonical = message.to_canonical_frame_bytes()?;

    assert!(RoomMessageEnvelope::from_canonical_frame_bytes(&[]).is_err());

    for len in 0..canonical.len() {
        let truncated = &canonical[..len];
        assert!(
            RoomMessageEnvelope::from_canonical_frame_bytes(truncated).is_err(),
            "truncated room-message frame of len {len} parsed successfully"
        );
    }

    let legacy_payload = message.to_bytes()?;
    assert!(RoomMessageEnvelope::from_canonical_frame_bytes(&legacy_payload).is_err());

    Ok(())
}

#[test]
fn mutated_room_message_frames_never_panic_or_authenticate() -> Result<()> {
    let mut room_outbound = RoomOutboundSession::new(
        "!p0-parser-room-message-bitflip:example.org",
        ALICE_USER_ID,
        ALICE_DEVICE_ID,
    );
    let room_key = room_outbound.room_key_payload();
    let message = room_outbound.encrypt_next(b"room bitflip target")?;
    let canonical = message.to_canonical_frame_bytes()?;

    for index in 0..canonical.len() {
        let mut mutated = canonical.clone();
        mutated[index] ^= 0x5a;

        let result =
            catch_unwind(AssertUnwindSafe(
                || match RoomMessageEnvelope::from_canonical_frame_bytes(&mutated) {
                    Ok(parsed) => {
                        let mut inbound =
                            RoomInboundSession::from_room_key_payload(room_key.clone());
                        inbound.decrypt(&parsed).map(|_| ())
                    }
                    Err(err) => Err(err),
                },
            ));

        assert!(
            result.is_ok(),
            "room-message parser/decrypt panicked at byte {index}"
        );
        assert!(
            result.unwrap().is_err(),
            "mutated room-message frame at byte {index} unexpectedly authenticated"
        );
    }

    Ok(())
}

#[test]
fn canonical_frame_type_confusion_is_rejected_by_specific_envelope_parsers() -> Result<()> {
    let hybrid =
        HybridEnvelope::new_mlkem768(b"pq-ciphertext".to_vec(), b"aead-ciphertext".to_vec());

    // SERVER/ATTACKER: valid HybridEnvelope payload but wrong frame type.
    // CLIENT E2EE: parser-specific header checks must reject type confusion.
    let wrong_hybrid_frame = Frame::canonical(
        ProtocolVersion::V2,
        FrameType::EcPqEpochEnvelope,
        hybrid.to_bytes()?,
    )
    .to_bytes()?;
    assert!(HybridEnvelope::from_canonical_frame_bytes(&wrong_hybrid_frame).is_err());

    let triple = EcPqEpochEnvelope::new(
        1,
        b"sender-ec-public-key".to_vec(),
        2,
        3,
        None,
        b"triple-aead-ciphertext".to_vec(),
    );

    let wrong_triple_frame = Frame::canonical(
        ProtocolVersion::V2,
        FrameType::HybridEnvelope,
        triple.to_bytes()?,
    )
    .to_bytes()?;
    assert!(EcPqEpochEnvelope::from_canonical_frame_bytes(&wrong_triple_frame).is_err());

    Ok(())
}

#[test]
fn parser_rejects_garbage_inputs_without_panic() {
    let garbage_cases: &[&[u8]] = &[
        b"",
        b"MPQFRAME",
        b"not-a-frame",
        &[0xff; 1],
        &[0xff; 8],
        &[0xff; 19],
        &[0xff; 64],
        &[0u8; 128],
    ];

    for garbage in garbage_cases {
        assert_no_parser_panic("garbage parser smoke", || {
            let _ = Frame::from_bytes(garbage);
            let _ = HybridEnvelope::from_canonical_frame_bytes(garbage);
            let _ = EcPqEpochEnvelope::from_canonical_frame_bytes(garbage);
            let _ = RoomMessageEnvelope::from_canonical_frame_bytes(garbage);
        });

        assert!(Frame::from_bytes(garbage).is_err());
        assert!(HybridEnvelope::from_canonical_frame_bytes(garbage).is_err());
        assert!(EcPqEpochEnvelope::from_canonical_frame_bytes(garbage).is_err());
        assert!(RoomMessageEnvelope::from_canonical_frame_bytes(garbage).is_err());
    }
}
