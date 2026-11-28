#![cfg(feature = "mlkem-pqcrypto")]

mod common;
use common::e2ee_test_world::*;
use safe_e2ee_core::room_session::{RoomInboundSession, RoomMessageEnvelope};

fn verified_bob_trust_store(
    owner_prefix: &str,
    bob_bundle: &DevicePublicBundle,
) -> Result<(TestOwner, TrustStore)> {
    let owner = TestOwner::new(owner_prefix);
    let mut trust_store = TrustStore::load(owner.as_str())?;
    let expected_bob = ExpectedDeviceIdentity::new(BOB_USER_ID, BOB_DEVICE_ID);

    trust_store.verify_or_pin_expected_bundle(expected_bob, bob_bundle)?;
    trust_store.mark_expected_device_verified(expected_bob)?;

    Ok((owner, trust_store))
}

fn seal_room_key_for_verified_bob(
    world: &AliceBobWorld,
    room_id: &str,
) -> Result<(
    TestOwner,
    RoomOutboundSession,
    safe_e2ee_core::room_key_distribution::EncryptedRoomKeyForDevice,
)> {
    let (owner, trust_store) =
        verified_bob_trust_store("p0-cross-context-room-key", &world.bob_bundle)?;
    let expected_bob = ExpectedDeviceIdentity::new(BOB_USER_ID, BOB_DEVICE_ID);

    let room_outbound = RoomOutboundSession::new(room_id, ALICE_USER_ID, ALICE_DEVICE_ID);
    let room_key = room_outbound.room_key_payload();
    let context =
        RoomKeyShareContext::from_room_key_payload(&room_key, expected_bob, 1, 1, 1, 1, true);

    let mut pq_transport = TestRoomKeyTransport::pq();
    let encrypted_room_key = world.e2ee.seal_room_key_for_room_epoch(
        &trust_store,
        RoomKeySharingPolicy::RequireVerified,
        &mut pq_transport,
        &room_key,
        expected_bob,
        &context,
    )?;

    Ok((owner, room_outbound, encrypted_room_key.encrypted))
}

#[test]
fn room_message_from_room_a_cannot_be_decrypted_by_room_b_session() -> Result<()> {
    let mut room_a_outbound = RoomOutboundSession::new(
        "!p0-cross-context-room-a:example.org",
        ALICE_USER_ID,
        ALICE_DEVICE_ID,
    );
    let room_a_key = room_a_outbound.room_key_payload();

    let room_b_outbound = RoomOutboundSession::new(
        "!p0-cross-context-room-b:example.org",
        ALICE_USER_ID,
        ALICE_DEVICE_ID,
    );
    let room_b_key = room_b_outbound.room_key_payload();

    let mut room_a_inbound = RoomInboundSession::from_room_key_payload(room_a_key);
    let mut room_b_inbound = RoomInboundSession::from_room_key_payload(room_b_key);

    let room_a_message = room_a_outbound.encrypt_next(b"room A only")?;

    assert_eq!(
        room_a_inbound.decrypt(&room_a_message)?.as_slice(),
        b"room A only"
    );

    assert!(room_b_inbound.decrypt(&room_a_message).is_err());

    Ok(())
}

#[test]
fn room_message_envelope_metadata_rebinding_is_rejected_before_aead_open() -> Result<()> {
    let mut room_outbound = RoomOutboundSession::new(
        "!p0-cross-context-metadata:example.org",
        ALICE_USER_ID,
        ALICE_DEVICE_ID,
    );
    let room_key = room_outbound.room_key_payload();
    let message = room_outbound.encrypt_next(b"metadata-bound room message")?;

    let mut changed_room_id = RoomInboundSession::from_room_key_payload(room_key.clone());
    let mut rebinding = message.clone();
    rebinding.room_id = "!attacker-room:example.org".to_owned();
    assert!(changed_room_id.decrypt(&rebinding).is_err());

    let mut changed_session_id = RoomInboundSession::from_room_key_payload(room_key.clone());
    let mut rebinding = message.clone();
    rebinding.session_id = "attacker-session-id".to_owned();
    assert!(changed_session_id.decrypt(&rebinding).is_err());

    let mut changed_sender_user = RoomInboundSession::from_room_key_payload(room_key.clone());
    let mut rebinding = message.clone();
    rebinding.sender_user_id = MALLORY_USER_ID.to_owned();
    assert!(changed_sender_user.decrypt(&rebinding).is_err());

    let mut changed_sender_device = RoomInboundSession::from_room_key_payload(room_key);
    let mut rebinding: RoomMessageEnvelope = message;
    rebinding.sender_device_id = MALLORY_DEVICE_ID.to_owned();
    assert!(changed_sender_device.decrypt(&rebinding).is_err());

    Ok(())
}

#[test]
fn room_key_event_header_rebinding_to_other_room_or_session_is_rejected() -> Result<()> {
    let world = AliceBobWorld::setup()?;
    let (_owner, _room_outbound, encrypted_room_key) =
        seal_room_key_for_verified_bob(&world, "!p0-cross-context-room-key-header:example.org")?;

    let mut changed_room = encrypted_room_key.clone();
    changed_room.room_id = "!attacker-room:example.org".to_owned();
    let mut pq_transport = TestRoomKeyTransport::pq();
    assert!(world
        .e2ee
        .open_room_key_from_device(&mut pq_transport, &changed_room, BOB_USER_ID, BOB_DEVICE_ID,)
        .is_err());

    let mut changed_session = encrypted_room_key.clone();
    changed_session.session_id = "attacker-session-id".to_owned();
    let mut pq_transport = TestRoomKeyTransport::pq();
    assert!(world
        .e2ee
        .open_room_key_from_device(
            &mut pq_transport,
            &changed_session,
            BOB_USER_ID,
            BOB_DEVICE_ID,
        )
        .is_err());

    let mut changed_sender_user = encrypted_room_key.clone();
    changed_sender_user.sender_user_id = MALLORY_USER_ID.to_owned();
    let mut pq_transport = TestRoomKeyTransport::pq();
    assert!(world
        .e2ee
        .open_room_key_from_device(
            &mut pq_transport,
            &changed_sender_user,
            BOB_USER_ID,
            BOB_DEVICE_ID,
        )
        .is_err());

    let mut changed_sender_device = encrypted_room_key;
    changed_sender_device.sender_device_id = MALLORY_DEVICE_ID.to_owned();
    let mut pq_transport = TestRoomKeyTransport::pq();
    assert!(world
        .e2ee
        .open_room_key_from_device(
            &mut pq_transport,
            &changed_sender_device,
            BOB_USER_ID,
            BOB_DEVICE_ID,
        )
        .is_err());

    Ok(())
}

#[test]
fn sparse_triple_ciphertext_cannot_be_replayed_under_wrong_hybrid_session_id() -> Result<()> {
    let mut world = AliceBobWorld::setup()?;

    let envelope_bytes = world
        .alice_triple
        .encrypt_next(&world.hybrid_session_id, b"hybrid-session-bound message")?;

    let wrong_hybrid_session_id = format!("{}-attacker-context", world.hybrid_session_id);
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
            &wrong_hybrid_session_id,
            &envelope_bytes,
        )
        .is_err());

    Ok(())
}

#[test]
fn one_to_one_ciphertext_for_alice_bob_cannot_be_decrypted_by_independent_alice_mallory_world(
) -> Result<()> {
    let mut alice_bob_world = AliceBobWorld::setup()?;
    let mut unrelated_world = AliceBobWorld::setup()?;

    let (_envelope, olm) = alice_bob_world
        .alice_encrypt_to_bob(b"this belongs to the first Alice/Bob session only")?;

    // The second world has a different Olm session and different EC-PQ epoch ratchet
    // state, even though the human-readable user/device ids are the same test
    // constants. Replaying ciphertext across independent session contexts must
    // fail before plaintext is exposed.
    assert!(unrelated_world.bob_receive_from_alice(&olm).is_err());

    Ok(())
}
