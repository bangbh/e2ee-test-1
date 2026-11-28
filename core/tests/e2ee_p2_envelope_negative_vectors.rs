#![cfg(any(feature = "post-quantum", feature = "mlkem-pqcrypto"))]

//! P2 — parser/envelope negative vectors for the production E2EE boundary.
//!
//! These tests are intentionally server-free. They model a malicious relay or
//! corrupted local storage delivering arbitrary bytes to the client E2EE core.
//! The required invariant is fail-closed parsing/decryption: malformed bytes,
//! legacy payload downgrade attempts, wrong frame headers, wrong AAD/context,
//! and ciphertext tampering must not authenticate.

use anyhow::Result;
use pqcrypto_mlkem::mlkem768;
use vodozemac::olm::Account;

use safe_e2ee_core::backup_envelope::{
    open_e2ee_backup_records, seal_e2ee_backup_records, BackupExportContext, BackupExportEnvelope,
    BackupRecoveryKey,
};
use safe_e2ee_core::e2ee_secret_store::{
    E2eeSecretRecord, E2eeSecretRecordKey, E2eeSecretRecordType,
};
use safe_e2ee_core::ec_pq_epoch_envelope::EcPqEpochEnvelope;
use safe_e2ee_core::general_sparse_pq::PQEpochUpdate;
use safe_e2ee_core::hybrid_envelope::HybridEnvelope;
use safe_e2ee_core::mldsa_identity::MLDSAIdentityKeyPair;
use safe_e2ee_core::protocol_frame::{CipherSuite, Frame, FrameType, ProtocolVersion, FRAME_MAGIC};
use safe_e2ee_core::room_session::{
    RoomInboundSession, RoomKeyPayload, RoomMessageEnvelope, RoomOutboundSession,
};
use safe_e2ee_core::signed_pq_key::SignedPQPublicKey;

const FRAME_PROTOCOL_VERSION_OFFSET: usize = 8;
const FRAME_CIPHER_SUITE_OFFSET: usize = 10;
const FRAME_TYPE_OFFSET: usize = 12;
const FRAME_RESERVED_OFFSET: usize = 14;
const FRAME_PAYLOAD_LEN_OFFSET: usize = 16;

fn set_u16_le(bytes: &mut [u8], offset: usize, value: u16) {
    bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

fn set_u32_le(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn assert_parse_err<T>(label: &str, result: Result<T>) {
    assert!(result.is_err(), "{label} unexpectedly parsed successfully");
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
        42,
        3,
        Some(PQEpochUpdate {
            epoch_id: 42,
            receiver_prekey_id: 9001,
            pq_ciphertext: b"pq-update-ciphertext".to_vec(),
        }),
        b"EC-PQ epoch ratchet-aead-ciphertext".to_vec(),
    )
}

fn sample_signed_pq_key() -> SignedPQPublicKey {
    let account = Account::new();
    let mldsa_identity = MLDSAIdentityKeyPair::new();
    let (pq_public_key, _pq_secret_key) = mlkem768::keypair();

    SignedPQPublicKey::sign_mlkem768(&account, &mldsa_identity, "ALICE_DEVICE", &pq_public_key)
}

fn backup_context() -> BackupExportContext {
    BackupExportContext::new(
        "@alice:example.org",
        "ALICE_DEVICE",
        "backup-2026-06-20",
        11,
        1_782_000_000,
    )
}

fn backup_recovery_key(byte: u8) -> BackupRecoveryKey {
    BackupRecoveryKey::from_high_entropy_bytes(vec![byte; 32])
        .expect("static test recovery key has enough entropy-length bytes")
}

fn sample_backup_records() -> Vec<E2eeSecretRecord> {
    vec![
        E2eeSecretRecord::new(
            E2eeSecretRecordKey::new(
                "@alice:example.org",
                "ALICE_DEVICE",
                E2eeSecretRecordType::RatchetState,
                "session/@bob:example.org/BOB_DEVICE",
                3,
            ),
            b"ratchet-state-secret".as_slice(),
        ),
        E2eeSecretRecord::new(
            E2eeSecretRecordKey::new(
                "@alice:example.org",
                "ALICE_DEVICE",
                E2eeSecretRecordType::RoomMessageKey,
                "room/!secure:example.org/session-1",
                4,
            ),
            b"room-message-key-secret".as_slice(),
        ),
    ]
}

#[test]
fn canonical_frame_rejects_header_length_and_trailing_mutations() -> Result<()> {
    let canonical = sample_hybrid_envelope().to_canonical_frame_bytes()?;

    assert_eq!(&canonical[..FRAME_MAGIC.len()], FRAME_MAGIC);
    assert!(Frame::from_bytes(&canonical).is_ok());

    for prefix_len in 0..canonical.len() {
        assert_parse_err(
            "truncated canonical frame prefix",
            Frame::from_bytes(&canonical[..prefix_len]),
        );
    }

    let mut bad_magic = canonical.clone();
    bad_magic[0] ^= 0x55;
    assert_parse_err("bad canonical frame magic", Frame::from_bytes(&bad_magic));

    let mut unknown_protocol = canonical.clone();
    set_u16_le(&mut unknown_protocol, FRAME_PROTOCOL_VERSION_OFFSET, 0xffff);
    assert_parse_err(
        "unknown canonical protocol version",
        Frame::from_bytes(&unknown_protocol),
    );

    let mut unknown_suite = canonical.clone();
    set_u16_le(&mut unknown_suite, FRAME_CIPHER_SUITE_OFFSET, 0xffff);
    assert_parse_err(
        "unknown canonical cipher suite",
        Frame::from_bytes(&unknown_suite),
    );

    let mut unknown_type = canonical.clone();
    set_u16_le(&mut unknown_type, FRAME_TYPE_OFFSET, 0xffff);
    assert_parse_err(
        "unknown canonical frame type",
        Frame::from_bytes(&unknown_type),
    );

    let mut reserved_nonzero = canonical.clone();
    set_u16_le(&mut reserved_nonzero, FRAME_RESERVED_OFFSET, 1);
    assert_parse_err(
        "non-zero canonical reserved field",
        Frame::from_bytes(&reserved_nonzero),
    );

    let mut declared_short = canonical.clone();
    set_u32_le(&mut declared_short, FRAME_PAYLOAD_LEN_OFFSET, 1);
    assert_parse_err(
        "declared payload length shorter than actual bytes",
        Frame::from_bytes(&declared_short),
    );

    let mut declared_long = canonical.clone();
    set_u32_le(&mut declared_long, FRAME_PAYLOAD_LEN_OFFSET, u32::MAX);
    assert_parse_err(
        "declared payload length longer than actual bytes",
        Frame::from_bytes(&declared_long),
    );

    let mut trailing = canonical.clone();
    trailing.extend_from_slice(b"trailing bytes");
    assert_parse_err(
        "canonical frame trailing bytes",
        Frame::from_bytes(&trailing),
    );

    Ok(())
}

#[test]
fn envelope_specific_parsers_reject_frame_type_confusion() -> Result<()> {
    let hybrid_payload = sample_hybrid_envelope().to_bytes()?;
    let sparse_payload = sample_ec_pq_epoch_envelope().to_bytes()?;

    let mut room_outbound = RoomOutboundSession::new(
        "!parser-negative:example.org",
        "@alice:example.org",
        "ALICE_DEVICE",
    );
    let room_key_payload = room_outbound.room_key_payload();
    let room_inbound_payload = RoomInboundSession::from_room_key_payload(room_key_payload.clone());
    let room_message = room_outbound.encrypt_next(b"parser negative room message")?;

    let signed_pq_payload = sample_signed_pq_key().to_bytes()?;

    let wrong_hybrid = Frame::canonical(
        ProtocolVersion::V2,
        FrameType::EcPqEpochEnvelope,
        hybrid_payload,
    )
    .to_bytes()?;
    assert_parse_err(
        "HybridEnvelope parser accepted EC-PQ Epoch frame type",
        HybridEnvelope::from_canonical_frame_bytes(&wrong_hybrid),
    );

    let wrong_sparse = Frame::canonical(
        ProtocolVersion::V2,
        FrameType::HybridEnvelope,
        sparse_payload,
    )
    .to_bytes()?;
    assert_parse_err(
        "EcPqEpochEnvelope parser accepted HybridEnvelope frame type",
        EcPqEpochEnvelope::from_canonical_frame_bytes(&wrong_sparse),
    );

    let wrong_room_key = Frame::canonical(
        ProtocolVersion::V1,
        FrameType::RoomMessageEnvelope,
        room_key_payload.to_bytes()?,
    )
    .to_bytes()?;
    assert_parse_err(
        "RoomKeyPayload parser accepted RoomMessageEnvelope frame type",
        RoomKeyPayload::from_canonical_frame_bytes(&wrong_room_key),
    );

    let wrong_room_inbound = Frame::canonical(
        ProtocolVersion::V1,
        FrameType::RoomKeyPayload,
        room_inbound_payload.to_bytes()?,
    )
    .to_bytes()?;
    assert_parse_err(
        "RoomInboundSession parser accepted RoomKeyPayload frame type",
        RoomInboundSession::from_canonical_frame_bytes(&wrong_room_inbound),
    );

    let wrong_room_message = Frame::canonical(
        ProtocolVersion::V1,
        FrameType::RoomKeyPayload,
        room_message.to_bytes()?,
    )
    .to_bytes()?;
    assert_parse_err(
        "RoomMessageEnvelope parser accepted RoomKeyPayload frame type",
        RoomMessageEnvelope::from_canonical_frame_bytes(&wrong_room_message),
    );

    let wrong_signed_pq = Frame::canonical(
        ProtocolVersion::V2,
        FrameType::DevicePublicBundle,
        signed_pq_payload,
    )
    .to_bytes()?;
    assert_parse_err(
        "SignedPQPublicKey parser accepted DevicePublicBundle frame type",
        SignedPQPublicKey::from_canonical_frame_bytes(&wrong_signed_pq),
    );

    Ok(())
}

#[test]
fn production_strict_paths_reject_legacy_payload_downgrade_attempts() -> Result<()> {
    let hybrid_legacy = sample_hybrid_envelope().to_bytes()?;
    let sparse_legacy = sample_ec_pq_epoch_envelope().to_bytes()?;

    let mut room_outbound = RoomOutboundSession::new(
        "!legacy-negative:example.org",
        "@alice:example.org",
        "ALICE_DEVICE",
    );
    let room_key = room_outbound.room_key_payload();
    let room_inbound = RoomInboundSession::from_room_key_payload(room_key.clone());
    let room_message = room_outbound.encrypt_next(b"legacy downgrade target")?;
    let signed_pq_legacy = sample_signed_pq_key().to_bytes()?;

    assert_parse_err(
        "legacy HybridEnvelope payload on canonical path",
        HybridEnvelope::from_canonical_frame_bytes(&hybrid_legacy),
    );
    assert_parse_err(
        "legacy EcPqEpochEnvelope payload on canonical path",
        EcPqEpochEnvelope::from_canonical_frame_bytes(&sparse_legacy),
    );
    assert_parse_err(
        "legacy RoomKeyPayload payload on canonical path",
        RoomKeyPayload::from_canonical_frame_bytes(&room_key.to_bytes()?),
    );
    assert_parse_err(
        "legacy RoomInboundSession payload on canonical path",
        RoomInboundSession::from_canonical_frame_bytes(&room_inbound.to_bytes()?),
    );
    assert_parse_err(
        "legacy RoomMessageEnvelope payload on canonical path",
        RoomMessageEnvelope::from_canonical_frame_bytes(&room_message.to_bytes()?),
    );
    assert_parse_err(
        "legacy SignedPQPublicKey payload on canonical path",
        SignedPQPublicKey::from_canonical_frame_bytes(&signed_pq_legacy),
    );

    Ok(())
}

#[test]
fn room_message_context_and_ciphertext_mutations_do_not_authenticate() -> Result<()> {
    let mut room_outbound = RoomOutboundSession::new(
        "!aad-negative:example.org",
        "@alice:example.org",
        "ALICE_DEVICE",
    );
    let room_key = room_outbound.room_key_payload();
    let envelope = room_outbound.encrypt_next(b"room aad binding target")?;

    let plaintext =
        RoomInboundSession::from_room_key_payload(room_key.clone()).decrypt(&envelope)?;
    assert_eq!(plaintext.as_slice(), b"room aad binding target");

    let mut wrong_room = envelope.clone();
    wrong_room.room_id = "!other-room:example.org".to_owned();
    assert_parse_err(
        "room message with wrong room id",
        RoomInboundSession::from_room_key_payload(room_key.clone()).decrypt(&wrong_room),
    );

    let mut wrong_sender_device = envelope.clone();
    wrong_sender_device.sender_device_id = "MALLORY_DEVICE".to_owned();
    assert_parse_err(
        "room message with wrong sender device id",
        RoomInboundSession::from_room_key_payload(room_key.clone()).decrypt(&wrong_sender_device),
    );

    let mut wrong_index = envelope.clone();
    wrong_index.message_index = wrong_index.message_index.saturating_add(1);
    assert_parse_err(
        "room message with tampered message index",
        RoomInboundSession::from_room_key_payload(room_key.clone()).decrypt(&wrong_index),
    );

    let mut tampered_ciphertext = envelope.clone();
    tampered_ciphertext.aead_ciphertext[0] ^= 0xa5;
    assert_parse_err(
        "room message with tampered ciphertext",
        RoomInboundSession::from_room_key_payload(room_key).decrypt(&tampered_ciphertext),
    );

    Ok(())
}

#[test]
fn backup_export_envelope_rejects_wrong_context_key_and_tampering() -> Result<()> {
    let context = backup_context();
    let recovery_key = backup_recovery_key(0x42);
    let records = sample_backup_records();

    let envelope = seal_e2ee_backup_records(context.clone(), &recovery_key, &records)?;
    let envelope_bytes = envelope.to_bytes()?;

    let restored = open_e2ee_backup_records(&context, &recovery_key, &envelope_bytes)?;
    assert_eq!(restored, records);

    let wrong_context = BackupExportContext::new(
        "@alice:example.org",
        "ALICE_DEVICE",
        "different-backup-id",
        context.backup_version,
        context.created_at_unix_seconds,
    );
    assert_parse_err(
        "backup envelope opened under wrong expected context",
        open_e2ee_backup_records(&wrong_context, &recovery_key, &envelope_bytes),
    );

    let wrong_key = backup_recovery_key(0x24);
    assert_parse_err(
        "backup envelope opened under wrong recovery key",
        open_e2ee_backup_records(&context, &wrong_key, &envelope_bytes),
    );

    let mut bad_magic = envelope_bytes.clone();
    bad_magic[0] ^= 0x55;
    assert_parse_err(
        "backup envelope with bad magic",
        BackupExportEnvelope::from_bytes(&bad_magic),
    );

    let mut bad_version = envelope_bytes.clone();
    bad_version[b"MPQBACKUP".len()] ^= 0x7f;
    assert_parse_err(
        "backup envelope with bad version",
        BackupExportEnvelope::from_bytes(&bad_version),
    );

    let mut bad_schema = envelope_bytes.clone();
    let schema_offset = b"MPQBACKUP".len() + 1;
    set_u16_le(&mut bad_schema, schema_offset, 0xffff);
    assert_parse_err(
        "backup envelope with bad schema version",
        BackupExportEnvelope::from_bytes(&bad_schema),
    );

    let mut trailing = envelope_bytes.clone();
    trailing.extend_from_slice(b"trailing bytes");
    assert_parse_err(
        "backup envelope with trailing bytes",
        BackupExportEnvelope::from_bytes(&trailing),
    );

    let mut salt_tampered = envelope.clone();
    salt_tampered.header.salt[0] ^= 0x01;
    let salt_tampered_bytes = salt_tampered.to_bytes()?;
    assert_parse_err(
        "backup envelope with tampered salt/AAD",
        open_e2ee_backup_records(&context, &recovery_key, &salt_tampered_bytes),
    );

    let mut nonce_tampered = envelope.clone();
    nonce_tampered.header.nonce[0] ^= 0x01;
    let nonce_tampered_bytes = nonce_tampered.to_bytes()?;
    assert_parse_err(
        "backup envelope with tampered nonce/AAD",
        open_e2ee_backup_records(&context, &recovery_key, &nonce_tampered_bytes),
    );

    let mut ciphertext_tampered = envelope.clone();
    ciphertext_tampered.ciphertext[0] ^= 0x01;
    let ciphertext_tampered_bytes = ciphertext_tampered.to_bytes()?;
    assert_parse_err(
        "backup envelope with tampered ciphertext",
        open_e2ee_backup_records(&context, &recovery_key, &ciphertext_tampered_bytes),
    );

    let mut context_tampered = envelope;
    context_tampered.header.context.backup_version = context_tampered
        .header
        .context
        .backup_version
        .saturating_add(1);
    let tampered_context = context_tampered.header.context.clone();
    let context_tampered_bytes = context_tampered.to_bytes()?;
    assert_parse_err(
        "backup envelope with tampered context/AAD",
        open_e2ee_backup_records(&tampered_context, &recovery_key, &context_tampered_bytes),
    );

    Ok(())
}

#[test]
fn garbage_inputs_fail_closed_without_panic() {
    let garbage_inputs: &[&[u8]] = &[
        b"",
        b"MPQFRAME",
        b"MPQBACKUP",
        b"not-a-valid-envelope",
        &[0xff; 1],
        &[0xff; 8],
        &[0xff; 31],
        &[0u8; 128],
    ];

    for input in garbage_inputs {
        assert!(Frame::from_bytes(input).is_err());
        assert!(HybridEnvelope::from_canonical_frame_bytes(input).is_err());
        assert!(EcPqEpochEnvelope::from_canonical_frame_bytes(input).is_err());
        assert!(RoomKeyPayload::from_canonical_frame_bytes(input).is_err());
        assert!(RoomInboundSession::from_canonical_frame_bytes(input).is_err());
        assert!(RoomMessageEnvelope::from_canonical_frame_bytes(input).is_err());
        assert!(SignedPQPublicKey::from_canonical_frame_bytes(input).is_err());
        assert!(BackupExportEnvelope::from_bytes(input).is_err());
    }
}

#[test]
fn canonical_roundtrips_still_work_for_supported_envelopes() -> Result<()> {
    let hybrid = sample_hybrid_envelope();
    let decoded_hybrid =
        HybridEnvelope::from_canonical_frame_bytes(&hybrid.to_canonical_frame_bytes()?)?;
    assert_eq!(decoded_hybrid, hybrid);

    let sparse = sample_ec_pq_epoch_envelope();
    let decoded_sparse =
        EcPqEpochEnvelope::from_canonical_frame_bytes(&sparse.to_canonical_frame_bytes()?)?;
    assert_eq!(decoded_sparse, sparse);

    let mut room_outbound = RoomOutboundSession::new(
        "!roundtrip:example.org",
        "@alice:example.org",
        "ALICE_DEVICE",
    );
    let room_key = room_outbound.room_key_payload();
    let decoded_room_key =
        RoomKeyPayload::from_canonical_frame_bytes(&room_key.to_canonical_frame_bytes()?)?;
    assert_eq!(decoded_room_key.room_id, room_key.room_id);
    assert_eq!(decoded_room_key.session_id, room_key.session_id);

    let room_message = room_outbound.encrypt_next(b"roundtrip")?;
    let decoded_room_message =
        RoomMessageEnvelope::from_canonical_frame_bytes(&room_message.to_canonical_frame_bytes()?)?;
    assert_eq!(decoded_room_message.room_id, room_message.room_id);
    assert_eq!(
        decoded_room_message.message_index,
        room_message.message_index
    );
    assert_eq!(
        decoded_room_message.aead_ciphertext,
        room_message.aead_ciphertext
    );

    let signed_pq = sample_signed_pq_key();
    let decoded_signed_pq =
        SignedPQPublicKey::from_canonical_frame_bytes(&signed_pq.to_canonical_frame_bytes()?)?;
    assert_eq!(decoded_signed_pq.device_id, signed_pq.device_id);
    assert_eq!(
        decoded_signed_pq.public_key_bytes,
        signed_pq.public_key_bytes
    );

    let frame = Frame::new(
        ProtocolVersion::V1,
        CipherSuite::MlKem768X25519XChaCha20Poly1305HkdfSha256Ed25519Mldsa44,
        FrameType::HybridEnvelope,
        b"payload".to_vec(),
    );
    assert_eq!(Frame::from_bytes(&frame.to_bytes()?)?, frame);

    Ok(())
}
