#![cfg(feature = "mlkem-pqcrypto")]

//! Phase 7 — Parser / Envelope Negative Vectors.
//!
//! This integration test is intentionally written as a single, readable
//! security scenario file. Each section separates what a real server would
//! receive/relay from what the client-side E2EE core must reject locally.
//!
//! Boundary reminder:
//! - SERVER: can store and relay public bundles and ciphertext bytes only.
//! - CLIENT E2EE: owns canonical parsing, header validation, AAD/frame binding,
//!   legacy rejection, and envelope integrity checks.

use anyhow::Result;

use safe_e2ee_core::e2ee_policy::E2eePolicy;
use safe_e2ee_core::ec_pq_epoch_envelope::EcPqEpochEnvelope;
use safe_e2ee_core::hybrid_envelope::HybridEnvelope;
use safe_e2ee_core::protocol_frame::{CipherSuite, Frame, FrameType, ProtocolVersion, FRAME_MAGIC};
use safe_e2ee_core::room_session::{RoomInboundSession, RoomKeyPayload, RoomMessageEnvelope};

const FRAME_PAYLOAD_LEN_OFFSET: usize = 16;
const FRAME_PAYLOAD_OFFSET: usize = 20;

fn set_u16_le(bytes: &mut [u8], offset: usize, value: u16) {
    bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

fn set_u32_le(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn assert_parse_err<T, F>(label: &str, parser: F)
where
    F: FnOnce() -> anyhow::Result<T>,
{
    assert!(parser().is_err(), "{label} should have been rejected");
}

fn sample_hybrid_envelope() -> HybridEnvelope {
    HybridEnvelope::new_mlkem768(
        b"sample-pq-ciphertext".to_vec(),
        b"sample-aead-ciphertext".to_vec(),
    )
}

fn sample_ec_pq_epoch_envelope() -> EcPqEpochEnvelope {
    EcPqEpochEnvelope::new(
        7,
        b"sender-next-ec-public-key".to_vec(),
        11,
        3,
        None,
        b"sample-triple-aead-ciphertext".to_vec(),
    )
}

fn sample_room_key_payload() -> RoomKeyPayload {
    RoomKeyPayload {
        room_id: "!room:example.org".to_owned(),
        session_id: "room-session-1".to_owned(),
        sender_user_id: "@alice:example.org".to_owned(),
        sender_device_id: "ALICE_DEVICE".to_owned(),
        index: 0,
        chain_key: [7u8; 32],
    }
}

fn sample_room_message_envelope() -> RoomMessageEnvelope {
    RoomMessageEnvelope {
        room_id: "!room:example.org".to_owned(),
        session_id: "room-session-1".to_owned(),
        sender_user_id: "@alice:example.org".to_owned(),
        sender_device_id: "ALICE_DEVICE".to_owned(),
        message_index: 42,
        aead_ciphertext: b"room-message-ciphertext".to_vec(),
    }
}

#[test]
fn phase7_server_relayed_frame_header_mutations_are_rejected_by_client_e2ee() -> Result<()> {
    // SERVER: A malicious or buggy relay may deliver bytes that look like a
    // message event but have malformed MPQFRAME headers.
    let canonical = sample_hybrid_envelope().to_canonical_frame_bytes()?;

    // CLIENT E2EE: every malformed header must fail closed before reaching the
    // envelope-specific parser.
    for prefix_len in 0..canonical.len() {
        let truncated = &canonical[..prefix_len];
        assert_parse_err("truncated canonical frame", || Frame::from_bytes(truncated));
    }

    let mut bad_magic = canonical.clone();
    bad_magic[0] ^= 0x55;
    assert_parse_err("bad frame magic", || Frame::from_bytes(&bad_magic));

    let mut unknown_protocol = canonical.clone();
    set_u16_le(&mut unknown_protocol, 8, 0xffff);
    assert_parse_err("unknown protocol version", || {
        Frame::from_bytes(&unknown_protocol)
    });

    let mut unknown_suite = canonical.clone();
    set_u16_le(&mut unknown_suite, 10, 0xffff);
    assert_parse_err("unknown cipher suite", || Frame::from_bytes(&unknown_suite));

    let mut unknown_type = canonical.clone();
    set_u16_le(&mut unknown_type, 12, 0xffff);
    assert_parse_err("unknown frame type", || Frame::from_bytes(&unknown_type));

    let mut reserved_nonzero = canonical.clone();
    set_u16_le(&mut reserved_nonzero, 14, 1);
    assert_parse_err("non-zero reserved field", || {
        Frame::from_bytes(&reserved_nonzero)
    });

    let mut trailing = canonical.clone();
    trailing.extend_from_slice(b"trailing-bytes");
    assert_parse_err("trailing bytes after canonical frame", || {
        Frame::from_bytes(&trailing)
    });

    Ok(())
}

#[test]
fn phase7_server_relayed_length_prefix_mutations_are_rejected_by_client_e2ee() -> Result<()> {
    // SERVER: Relay/storage may corrupt or maliciously alter the global frame
    // payload length.
    let canonical = sample_hybrid_envelope().to_canonical_frame_bytes()?;

    // CLIENT E2EE: declared length shorter than actual payload leaves trailing
    // bytes and must be rejected.
    let mut declared_short = canonical.clone();
    set_u32_le(&mut declared_short, FRAME_PAYLOAD_LEN_OFFSET, 1);
    assert_parse_err("short declared frame payload length", || {
        Frame::from_bytes(&declared_short)
    });

    // CLIENT E2EE: declared length longer than actual bytes is truncation and
    // must be rejected.
    let mut declared_long = canonical.clone();
    set_u32_le(&mut declared_long, FRAME_PAYLOAD_LEN_OFFSET, u32::MAX);
    assert_parse_err("long declared frame payload length", || {
        Frame::from_bytes(&declared_long)
    });

    // CLIENT E2EE: envelope-internal length prefixes are also authenticated by
    // strict parsing. Here we mutate the HybridEnvelope PQ ciphertext length.
    let mut internal_long = canonical.clone();
    let hybrid_pq_len_offset = FRAME_PAYLOAD_OFFSET + 2;
    set_u32_le(&mut internal_long, hybrid_pq_len_offset, u32::MAX);
    assert_parse_err("long internal HybridEnvelope PQ length", || {
        HybridEnvelope::from_canonical_frame_bytes(&internal_long)
    });

    Ok(())
}

#[test]
fn phase7_client_e2ee_rejects_frame_type_confusion_across_envelope_parsers() -> Result<()> {
    // SERVER: An attacker may try to deliver a valid MPQFRAME with a valid
    // payload but label it as the wrong frame type.
    let hybrid_payload = sample_hybrid_envelope().to_bytes()?;
    let triple_payload = sample_ec_pq_epoch_envelope().to_bytes()?;
    let room_key_payload = sample_room_key_payload().to_bytes()?;
    let room_inbound_payload =
        RoomInboundSession::from_room_key_payload(sample_room_key_payload()).to_bytes()?;
    let room_message_payload = sample_room_message_envelope().to_bytes()?;

    // CLIENT E2EE: parser-specific expected headers must reject type confusion.
    let wrong_hybrid = Frame::canonical(
        ProtocolVersion::V2,
        FrameType::EcPqEpochEnvelope,
        hybrid_payload,
    )
    .to_bytes()?;
    assert_parse_err("HybridEnvelope with EC-PQ Epoch frame type", || {
        HybridEnvelope::from_canonical_frame_bytes(&wrong_hybrid)
    });

    let wrong_triple = Frame::canonical(
        ProtocolVersion::V2,
        FrameType::HybridEnvelope,
        triple_payload,
    )
    .to_bytes()?;
    assert_parse_err("EcPqEpochEnvelope with HybridEnvelope frame type", || {
        EcPqEpochEnvelope::from_canonical_frame_bytes(&wrong_triple)
    });

    let wrong_room_key = Frame::canonical(
        ProtocolVersion::V1,
        FrameType::RoomMessageEnvelope,
        room_key_payload,
    )
    .to_bytes()?;
    assert_parse_err("RoomKeyPayload with RoomMessageEnvelope frame type", || {
        RoomKeyPayload::from_canonical_frame_bytes(&wrong_room_key)
    });

    let wrong_room_inbound = Frame::canonical(
        ProtocolVersion::V1,
        FrameType::RoomKeyPayload,
        room_inbound_payload,
    )
    .to_bytes()?;
    assert_parse_err("RoomInboundSession with RoomKeyPayload frame type", || {
        RoomInboundSession::from_canonical_frame_bytes(&wrong_room_inbound)
    });

    let wrong_room_message = Frame::canonical(
        ProtocolVersion::V1,
        FrameType::RoomKeyPayload,
        room_message_payload,
    )
    .to_bytes()?;
    assert_parse_err("RoomMessageEnvelope with RoomKeyPayload frame type", || {
        RoomMessageEnvelope::from_canonical_frame_bytes(&wrong_room_message)
    });

    Ok(())
}

#[test]
fn phase7_client_e2ee_rejects_legacy_payloads_on_production_strict_paths() -> Result<()> {
    // SERVER: A downgrade attempt may relay old legacy payloads instead of
    // canonical MPQFRAME bytes.
    let legacy_hybrid = sample_hybrid_envelope().to_bytes()?;
    let legacy_triple = sample_ec_pq_epoch_envelope().to_bytes()?;
    let legacy_room_key = sample_room_key_payload().to_bytes()?;
    let legacy_room_inbound =
        RoomInboundSession::from_room_key_payload(sample_room_key_payload()).to_bytes()?;
    let legacy_room_message = sample_room_message_envelope().to_bytes()?;

    // CLIENT E2EE: production strict paths must reject legacy payloads. Legacy
    // migration parsers are gated separately and must not be used by the app's
    // production receive path.
    assert_parse_err("legacy HybridEnvelope on canonical path", || {
        HybridEnvelope::from_canonical_frame_bytes(&legacy_hybrid)
    });
    assert_parse_err("legacy EcPqEpochEnvelope on canonical path", || {
        EcPqEpochEnvelope::from_canonical_frame_bytes(&legacy_triple)
    });
    assert_parse_err("legacy RoomKeyPayload on canonical path", || {
        RoomKeyPayload::from_canonical_frame_bytes(&legacy_room_key)
    });
    assert_parse_err("legacy RoomInboundSession on canonical path", || {
        RoomInboundSession::from_canonical_frame_bytes(&legacy_room_inbound)
    });
    assert_parse_err("legacy RoomMessageEnvelope on canonical path", || {
        RoomMessageEnvelope::from_canonical_frame_bytes(&legacy_room_message)
    });

    Ok(())
}

#[test]
fn phase7_production_policy_matches_parser_boundary() -> Result<()> {
    // SERVER: Relay delivers bytes only. It cannot decide whether a frame is
    // canonical or allowed by production policy.
    let policy = E2eePolicy::production();
    let canonical = sample_hybrid_envelope().to_canonical_frame_bytes()?;
    let legacy = sample_hybrid_envelope().to_bytes()?;

    // CLIENT E2EE: production policy accepts canonical MPQFRAME and rejects
    // non-canonical payloads before application logic sees plaintext.
    assert!(policy
        .ensure_canonical_frame(&canonical, "HybridEnvelope")
        .is_ok());
    assert!(policy
        .ensure_canonical_frame(&legacy, "HybridEnvelope")
        .is_err());

    Ok(())
}

#[test]
fn phase7_deterministic_fuzz_smoke_for_frame_parser_never_panics() -> Result<()> {
    // SERVER: A hostile network can flip arbitrary bytes.
    let seeds = [
        sample_hybrid_envelope().to_canonical_frame_bytes()?,
        sample_ec_pq_epoch_envelope().to_canonical_frame_bytes()?,
        sample_room_key_payload().to_canonical_frame_bytes()?,
        RoomInboundSession::from_room_key_payload(sample_room_key_payload())
            .to_canonical_frame_bytes()?,
        sample_room_message_envelope().to_canonical_frame_bytes()?,
    ];

    // CLIENT E2EE: parser must never panic. This is not a replacement for
    // cargo-fuzz, but it gives CI a deterministic mutation corpus.
    for seed in seeds {
        for index in 0..seed.len() {
            let mut mutated = seed.clone();
            mutated[index] ^= 0xa5;

            let result = std::panic::catch_unwind(|| {
                let _ = Frame::from_bytes(&mutated);
                let _ = HybridEnvelope::from_canonical_frame_bytes(&mutated);
                let _ = EcPqEpochEnvelope::from_canonical_frame_bytes(&mutated);
                let _ = RoomKeyPayload::from_canonical_frame_bytes(&mutated);
                let _ = RoomInboundSession::from_canonical_frame_bytes(&mutated);
                let _ = RoomMessageEnvelope::from_canonical_frame_bytes(&mutated);
            });

            assert!(result.is_ok(), "parser panicked on mutated byte {index}");
        }
    }

    Ok(())
}

#[test]
fn phase7_canonical_roundtrip_still_works_after_negative_vector_hardening() -> Result<()> {
    // CLIENT E2EE: negative-vector hardening must not break valid canonical
    // messages. These are sanity checks for each main parser class.
    let hybrid = sample_hybrid_envelope();
    let decoded_hybrid =
        HybridEnvelope::from_canonical_frame_bytes(&hybrid.to_canonical_frame_bytes()?)?;
    assert_eq!(decoded_hybrid, hybrid);

    let triple = sample_ec_pq_epoch_envelope();
    let decoded_triple =
        EcPqEpochEnvelope::from_canonical_frame_bytes(&triple.to_canonical_frame_bytes()?)?;
    assert_eq!(decoded_triple, triple);

    let room_key = sample_room_key_payload();
    let decoded_room_key =
        RoomKeyPayload::from_canonical_frame_bytes(&room_key.to_canonical_frame_bytes()?)?;
    assert_eq!(decoded_room_key.room_id, room_key.room_id);
    assert_eq!(decoded_room_key.session_id, room_key.session_id);
    assert_eq!(decoded_room_key.chain_key, room_key.chain_key);

    let inbound = RoomInboundSession::from_room_key_payload(sample_room_key_payload());
    let decoded_inbound =
        RoomInboundSession::from_canonical_frame_bytes(&inbound.to_canonical_frame_bytes()?)?;
    assert_eq!(decoded_inbound.room_id, inbound.room_id);
    assert_eq!(decoded_inbound.session_id, inbound.session_id);
    assert_eq!(decoded_inbound.chain_key, inbound.chain_key);

    let message = sample_room_message_envelope();
    let decoded_message =
        RoomMessageEnvelope::from_canonical_frame_bytes(&message.to_canonical_frame_bytes()?)?;
    assert_eq!(decoded_message.room_id, message.room_id);
    assert_eq!(decoded_message.session_id, message.session_id);
    assert_eq!(decoded_message.sender_user_id, message.sender_user_id);
    assert_eq!(decoded_message.sender_device_id, message.sender_device_id);
    assert_eq!(decoded_message.message_index, message.message_index);
    assert_eq!(decoded_message.aead_ciphertext, message.aead_ciphertext);

    // Header sanity for the first seed.
    let frame = Frame::from_bytes(&sample_hybrid_envelope().to_canonical_frame_bytes()?)?;
    frame.expect_header(
        ProtocolVersion::V2,
        CipherSuite::MlKem768X25519XChaCha20Poly1305HkdfSha256Ed25519Mldsa44,
        FrameType::HybridEnvelope,
    )?;
    assert_eq!(FRAME_MAGIC, *b"MPQFRAME");

    Ok(())
}
