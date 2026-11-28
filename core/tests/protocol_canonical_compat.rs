#![cfg(feature = "post-quantum")]
use anyhow::Result;

use pqcrypto_mlkem::mlkem768;

use vodozemac::olm::Account;

use safe_e2ee_core::device_bundle::DevicePublicBundle;
use safe_e2ee_core::ec_pq_epoch_envelope::EcPqEpochEnvelope;
use safe_e2ee_core::general_sparse_pq::PQEpochUpdate;
use safe_e2ee_core::hybrid_envelope::{HybridEnvelope, PQAlgorithm};
use safe_e2ee_core::mldsa_identity::MLDSAIdentityKeyPair;
use safe_e2ee_core::protocol_frame::{Frame, FrameType, ProtocolVersion};
use safe_e2ee_core::room_session::{RoomInboundSession, RoomKeyPayload, RoomMessageEnvelope};
use safe_e2ee_core::signed_pq_key::SignedPQPublicKey;

#[test]
fn public_from_bytes_accepts_canonical_hybrid_envelope() -> Result<()> {
    let envelope = HybridEnvelope::new_mlkem768(vec![1, 2, 3], vec![10, 20, 30, 40]);

    let canonical = envelope.to_canonical_frame_bytes()?;
    let decoded = HybridEnvelope::from_bytes(&canonical)?;

    assert_eq!(decoded.version, envelope.version);
    assert_eq!(decoded.pq_algorithm, PQAlgorithm::MlKem768);
    assert_eq!(decoded.pq_ciphertext, envelope.pq_ciphertext);
    assert_eq!(decoded.aead_ciphertext, envelope.aead_ciphertext);

    let frame = Frame::from_bytes(&canonical)?;
    assert_eq!(frame.protocol_version, ProtocolVersion::V2);
    assert_eq!(frame.frame_type, FrameType::HybridEnvelope);

    Ok(())
}

#[test]
fn public_from_bytes_accepts_canonical_ec_pq_epoch_envelope() -> Result<()> {
    let envelope = EcPqEpochEnvelope::new(
        8,
        vec![1, 2, 3, 4],
        101,
        6,
        Some(PQEpochUpdate {
            epoch_id: 101,
            receiver_prekey_id: 9001,
            pq_ciphertext: vec![50, 51, 52],
        }),
        vec![60, 61, 62, 63],
    );

    let canonical = envelope.to_canonical_frame_bytes()?;
    let decoded = EcPqEpochEnvelope::from_bytes(&canonical)?;

    assert_eq!(decoded, envelope);

    let frame = Frame::from_bytes(&canonical)?;
    assert_eq!(frame.protocol_version, ProtocolVersion::V2);
    assert_eq!(frame.frame_type, FrameType::EcPqEpochEnvelope);

    Ok(())
}

#[test]
fn public_from_bytes_accepts_canonical_signed_pq_public_key() -> Result<()> {
    let account = Account::new();
    let mldsa_identity = MLDSAIdentityKeyPair::new();
    let (pq_public_key, _pq_secret_key) = mlkem768::keypair();

    let signed_key =
        SignedPQPublicKey::sign_mlkem768(&account, &mldsa_identity, "DEVICEID", &pq_public_key);

    let canonical = signed_key.to_canonical_frame_bytes()?;
    let decoded = SignedPQPublicKey::from_bytes(&canonical)?;

    assert_eq!(decoded.algorithm, signed_key.algorithm);
    assert_eq!(decoded.device_id, signed_key.device_id);
    assert_eq!(decoded.signer_ed25519_key, signed_key.signer_ed25519_key);
    assert_eq!(
        decoded.signer_mldsa_public_key_bytes,
        signed_key.signer_mldsa_public_key_bytes
    );
    assert_eq!(decoded.public_key_bytes, signed_key.public_key_bytes);
    assert_eq!(
        decoded.ed25519_signature.to_bytes(),
        signed_key.ed25519_signature.to_bytes()
    );
    assert_eq!(
        decoded.mldsa_signature_bytes,
        signed_key.mldsa_signature_bytes
    );

    let frame = Frame::from_bytes(&canonical)?;
    assert_eq!(frame.protocol_version, ProtocolVersion::V2);
    assert_eq!(frame.frame_type, FrameType::SignedPQPublicKey);

    Ok(())
}

#[test]
fn public_from_bytes_accepts_canonical_device_public_bundle() -> Result<()> {
    let account = Account::new();
    let one_time_account = Account::new();
    let one_time_key = one_time_account.curve25519_key();

    let mldsa_identity = MLDSAIdentityKeyPair::new();
    let (pq_public_key, _pq_secret_key) = mlkem768::keypair();

    let bundle = DevicePublicBundle::create(
        "@alice:example.org",
        "ALICE_DEVICE",
        &account,
        &mldsa_identity,
        one_time_key,
        &pq_public_key,
    )?;

    let canonical = bundle.to_canonical_frame_bytes()?;
    let decoded = DevicePublicBundle::from_bytes(&canonical)?;

    assert_eq!(decoded.user_id, bundle.user_id);
    assert_eq!(decoded.device_id, bundle.device_id);
    assert_eq!(decoded.curve25519_key, bundle.curve25519_key);
    assert_eq!(decoded.ed25519_key, bundle.ed25519_key);
    assert_eq!(
        decoded.mldsa_identity_public_key_bytes,
        bundle.mldsa_identity_public_key_bytes
    );
    assert_eq!(decoded.one_time_key, bundle.one_time_key);
    assert_eq!(
        decoded.signed_pq_key_bundle_bytes,
        bundle.signed_pq_key_bundle_bytes
    );
    assert_eq!(
        decoded.bundle_ed25519_signature.to_bytes(),
        bundle.bundle_ed25519_signature.to_bytes()
    );
    assert_eq!(
        decoded.bundle_mldsa_signature_bytes,
        bundle.bundle_mldsa_signature_bytes
    );

    let frame = Frame::from_bytes(&canonical)?;
    assert_eq!(frame.protocol_version, ProtocolVersion::V2);
    assert_eq!(frame.frame_type, FrameType::DevicePublicBundle);

    Ok(())
}

#[test]
fn public_from_bytes_accepts_canonical_room_key_payload() -> Result<()> {
    let payload = RoomKeyPayload {
        room_id: "!room:example.org".to_owned(),
        session_id: "session".to_owned(),
        sender_user_id: "@alice:example.org".to_owned(),
        sender_device_id: "ALICE_DEVICE".to_owned(),
        index: 7,
        chain_key: [9u8; 32],
    };

    let canonical = payload.to_canonical_frame_bytes()?;
    let decoded = RoomKeyPayload::from_bytes(&canonical)?;

    assert_eq!(decoded.room_id, payload.room_id);
    assert_eq!(decoded.session_id, payload.session_id);
    assert_eq!(decoded.sender_user_id, payload.sender_user_id);
    assert_eq!(decoded.sender_device_id, payload.sender_device_id);
    assert_eq!(decoded.index, payload.index);
    assert_eq!(decoded.chain_key, payload.chain_key);

    let frame = Frame::from_bytes(&canonical)?;
    assert_eq!(frame.protocol_version, ProtocolVersion::V1);
    assert_eq!(frame.frame_type, FrameType::RoomKeyPayload);

    Ok(())
}

#[test]
fn public_from_bytes_accepts_canonical_room_inbound_session() -> Result<()> {
    let payload = RoomKeyPayload {
        room_id: "!room:example.org".to_owned(),
        session_id: "session".to_owned(),
        sender_user_id: "@alice:example.org".to_owned(),
        sender_device_id: "ALICE_DEVICE".to_owned(),
        index: 7,
        chain_key: [9u8; 32],
    };

    let session = RoomInboundSession::from_room_key_payload(payload);

    let canonical = session.to_canonical_frame_bytes()?;
    let decoded = RoomInboundSession::from_bytes(&canonical)?;

    assert_eq!(decoded.room_id, session.room_id);
    assert_eq!(decoded.session_id, session.session_id);
    assert_eq!(decoded.sender_user_id, session.sender_user_id);
    assert_eq!(decoded.sender_device_id, session.sender_device_id);
    assert_eq!(decoded.current_index, session.current_index);
    assert_eq!(decoded.chain_key, session.chain_key);

    let frame = Frame::from_bytes(&canonical)?;
    assert_eq!(frame.protocol_version, ProtocolVersion::V1);
    assert_eq!(frame.frame_type, FrameType::RoomInboundSession);

    Ok(())
}

#[test]
fn public_from_bytes_accepts_canonical_room_message_envelope() -> Result<()> {
    let envelope = RoomMessageEnvelope {
        room_id: "!room:example.org".to_owned(),
        session_id: "session".to_owned(),
        sender_user_id: "@alice:example.org".to_owned(),
        sender_device_id: "ALICE_DEVICE".to_owned(),
        message_index: 42,
        aead_ciphertext: vec![1, 2, 3, 4, 5],
    };

    let canonical = envelope.to_canonical_frame_bytes()?;
    let decoded = RoomMessageEnvelope::from_bytes(&canonical)?;

    assert_eq!(decoded.room_id, envelope.room_id);
    assert_eq!(decoded.session_id, envelope.session_id);
    assert_eq!(decoded.sender_user_id, envelope.sender_user_id);
    assert_eq!(decoded.sender_device_id, envelope.sender_device_id);
    assert_eq!(decoded.message_index, envelope.message_index);
    assert_eq!(decoded.aead_ciphertext, envelope.aead_ciphertext);

    let frame = Frame::from_bytes(&canonical)?;
    assert_eq!(frame.protocol_version, ProtocolVersion::V1);
    assert_eq!(frame.frame_type, FrameType::RoomMessageEnvelope);

    Ok(())
}

#[test]
fn compatibility_helpers_accept_legacy_payloads() -> Result<()> {
    let hybrid = HybridEnvelope::new_mlkem768(vec![1, 2, 3], vec![10, 20, 30, 40]);

    let hybrid_legacy = hybrid.to_bytes()?;
    let hybrid_decoded = HybridEnvelope::from_canonical_or_legacy_bytes(&hybrid_legacy)?;
    assert_eq!(hybrid_decoded, hybrid);

    let triple = EcPqEpochEnvelope::new(8, vec![1, 2, 3, 4], 101, 6, None, vec![60, 61, 62, 63]);

    let triple_legacy = triple.to_bytes()?;
    let triple_decoded = EcPqEpochEnvelope::from_canonical_or_legacy_bytes(&triple_legacy)?;
    assert_eq!(triple_decoded, triple);

    let room_key = RoomKeyPayload {
        room_id: "!room:example.org".to_owned(),
        session_id: "session".to_owned(),
        sender_user_id: "@alice:example.org".to_owned(),
        sender_device_id: "ALICE_DEVICE".to_owned(),
        index: 7,
        chain_key: [9u8; 32],
    };

    let room_key_legacy = room_key.to_bytes()?;
    let room_key_decoded = RoomKeyPayload::from_canonical_or_legacy_bytes(&room_key_legacy)?;

    assert_eq!(room_key_decoded.room_id, room_key.room_id);
    assert_eq!(room_key_decoded.session_id, room_key.session_id);
    assert_eq!(room_key_decoded.sender_user_id, room_key.sender_user_id);
    assert_eq!(room_key_decoded.sender_device_id, room_key.sender_device_id);
    assert_eq!(room_key_decoded.index, room_key.index);
    assert_eq!(room_key_decoded.chain_key, room_key.chain_key);

    Ok(())
}
