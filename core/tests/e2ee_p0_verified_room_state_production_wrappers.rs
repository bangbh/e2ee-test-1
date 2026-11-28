#![cfg(feature = "mlkem-pqcrypto")]

mod common;
use common::e2ee_test_world::*;

use safe_e2ee_core::verified_room_state::*;

fn create_joined_alice_bob_room(
    alice_key: &MLDSAIdentityKeyPair,
    bob_key: &MLDSAIdentityKeyPair,
    room_id: &str,
) -> Result<VerifiedRoomState> {
    let mut signers = TrustedRoomSigners::new();
    signers.add_verified_device(
        ExpectedDeviceIdentity::new(ALICE_USER_ID, ALICE_DEVICE_ID),
        alice_key.public_key_bytes(),
    );
    signers.add_verified_device(
        ExpectedDeviceIdentity::new(BOB_USER_ID, BOB_DEVICE_ID),
        bob_key.public_key_bytes(),
    );

    let create = sign_room_state_event(
        unsigned_room_create_event(room_id, "$create", ALICE_USER_ID, ALICE_DEVICE_ID),
        alice_key,
    )?;
    let mut state = VerifiedRoomState::from_create_event(&signers, &create)?;

    let invite = sign_room_state_event(
        unsigned_invite_event(
            room_id,
            "$invite-bob",
            state.last_event_id(),
            ALICE_USER_ID,
            ALICE_DEVICE_ID,
            BOB_USER_ID,
            BOB_DEVICE_ID,
            state.room_epoch(),
            state.member_epoch() + 1,
        ),
        alice_key,
    )?;
    state.apply_event(&signers, &invite)?;

    let join = sign_room_state_event(
        unsigned_join_event(
            room_id,
            "$join-bob",
            state.last_event_id(),
            BOB_USER_ID,
            BOB_DEVICE_ID,
            state.room_epoch(),
            state.member_epoch() + 1,
        ),
        bob_key,
    )?;
    state.apply_event(&signers, &join)?;

    Ok(state)
}

#[test]
fn production_verified_wrappers_bind_room_key_to_verified_room_state_hash() -> Result<()> {
    let world = AliceBobWorld::setup()?;
    let trust_owner = TestOwner::new("verified-room-state-prod-wrapper-trust");
    let runtime = RuntimeDir::new("verified-room-state-prod-wrapper-replay");

    let expected_bob = ExpectedDeviceIdentity::new(BOB_USER_ID, BOB_DEVICE_ID);
    let mut trust_store = TrustStore::load(trust_owner.as_str())?;
    trust_store.verify_or_pin_expected_bundle(expected_bob, &world.bob_bundle)?;
    trust_store.mark_expected_device_verified(expected_bob)?;

    let alice_key = MLDSAIdentityKeyPair::new();
    let bob_key = MLDSAIdentityKeyPair::new();
    let room_id = "!verified-prod-wrapper:example.org";
    let verified_state = create_joined_alice_bob_room(&alice_key, &bob_key, room_id)?;

    let mut outbound = RoomOutboundSession::new(room_id, ALICE_USER_ID, ALICE_DEVICE_ID);
    let room_key = outbound.room_key_payload();

    let mut transport = TestRoomKeyTransport::pq();
    let encrypted = world.e2ee.seal_room_key_for_verified_room_member(
        &trust_store,
        RoomKeySharingPolicy::RequireVerified,
        &verified_state,
        &mut transport,
        &room_key,
        expected_bob,
    )?;

    assert_eq!(encrypted.room_state_hash, verified_state.state_hash());
    assert_ne!(encrypted.room_state_hash, [0u8; 32]);

    let mut transport = TestRoomKeyTransport::pq();
    let mut replay = ReplayProtectionState::load_from_path(
        "verified-prod-wrapper-open",
        runtime.replay_path("verified-prod-wrapper-open"),
    )?;
    let mut inbound = world.e2ee.open_room_key_for_verified_room_state(
        &mut transport,
        &mut replay,
        &verified_state,
        &encrypted,
        expected_bob,
    )?;

    assert_eq!(inbound.room_id, room_id);
    assert_eq!(inbound.session_id, room_key.session_id);
    assert_eq!(inbound.sender_user_id, ALICE_USER_ID);
    assert_eq!(inbound.sender_device_id, ALICE_DEVICE_ID);

    let mut tampered = encrypted.clone();
    tampered.room_state_hash[0] ^= 0x80;

    let mut transport = TestRoomKeyTransport::pq();
    let mut replay = ReplayProtectionState::load_from_path(
        "verified-prod-wrapper-tampered-open",
        runtime.replay_path("verified-prod-wrapper-tampered-open"),
    )?;
    assert!(world
        .e2ee
        .open_room_key_for_verified_room_state(
            &mut transport,
            &mut replay,
            &verified_state,
            &tampered,
            expected_bob,
        )
        .is_err());

    let envelope = world.e2ee.encrypt_room_message_for_verified_room_state(
        &mut outbound,
        b"hello via verified-state wrapper",
        &verified_state,
        true,
    )?;

    let plaintext = world.e2ee.decrypt_room_message_for_verified_room_state(
        &mut inbound,
        &envelope,
        &verified_state,
        true,
    )?;
    assert_eq!(plaintext, b"hello via verified-state wrapper");

    drop(trust_store);
    drop(trust_owner);
    Ok(())
}
