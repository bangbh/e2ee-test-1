#![cfg(feature = "mlkem-pqcrypto")]

mod common;
use common::e2ee_test_world::*;
use safe_e2ee_core::verified_room_state::*;

fn trusted_signers(
    alice_key: &MLDSAIdentityKeyPair,
    bob_key: &MLDSAIdentityKeyPair,
    mallory_key: &MLDSAIdentityKeyPair,
) -> TrustedRoomSigners {
    let mut signers = TrustedRoomSigners::new();
    signers.add_verified_device(
        ExpectedDeviceIdentity::new(ALICE_USER_ID, ALICE_DEVICE_ID),
        alice_key.public_key_bytes(),
    );
    signers.add_verified_device(
        ExpectedDeviceIdentity::new(BOB_USER_ID, BOB_DEVICE_ID),
        bob_key.public_key_bytes(),
    );
    signers.add_verified_device(
        ExpectedDeviceIdentity::new(MALLORY_USER_ID, MALLORY_DEVICE_ID),
        mallory_key.public_key_bytes(),
    );
    signers
}

fn create_verified_room(
    signers: &TrustedRoomSigners,
    alice_key: &MLDSAIdentityKeyPair,
    room_id: &str,
) -> Result<VerifiedRoomState> {
    let create = sign_room_state_event(
        unsigned_room_create_event(room_id, "$create", ALICE_USER_ID, ALICE_DEVICE_ID),
        alice_key,
    )?;
    VerifiedRoomState::from_create_event(signers, &create)
}

#[test]
fn malicious_server_cannot_add_mallory_without_authorized_invite_and_join() -> Result<()> {
    let alice_key = MLDSAIdentityKeyPair::new();
    let bob_key = MLDSAIdentityKeyPair::new();
    let mallory_key = MLDSAIdentityKeyPair::new();
    let signers = trusted_signers(&alice_key, &bob_key, &mallory_key);

    let room_id = "!verified-membership-malicious-server:example.org";
    let mut state = create_verified_room(&signers, &alice_key, room_id)?;

    // SERVER ATTACK: server claims Mallory joined, but there is no verified
    // Invite event from Alice/admin in the local client state.
    let fake_join = sign_room_state_event(
        unsigned_join_event(
            room_id,
            "$join-mallory-without-invite",
            "$create",
            MALLORY_USER_ID,
            MALLORY_DEVICE_ID,
            state.room_epoch(),
            state.member_epoch() + 1,
        ),
        &mallory_key,
    )?;

    assert!(state.apply_event(&signers, &fake_join).is_err());

    let room_outbound = RoomOutboundSession::new(room_id, ALICE_USER_ID, ALICE_DEVICE_ID);
    let room_key = room_outbound.room_key_payload();
    let mallory = ExpectedDeviceIdentity::new(MALLORY_USER_ID, MALLORY_DEVICE_ID);

    assert!(state
        .build_room_key_share_context(&room_key, mallory)
        .is_err());

    Ok(())
}

#[test]
fn authorized_invite_then_target_signed_join_can_receive_room_key_context() -> Result<()> {
    let alice_key = MLDSAIdentityKeyPair::new();
    let bob_key = MLDSAIdentityKeyPair::new();
    let mallory_key = MLDSAIdentityKeyPair::new();
    let signers = trusted_signers(&alice_key, &bob_key, &mallory_key);

    let room_id = "!verified-membership-happy-path:example.org";
    let mut state = create_verified_room(&signers, &alice_key, room_id)?;

    let invite_bob = sign_room_state_event(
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
        &alice_key,
    )?;
    state.apply_event(&signers, &invite_bob)?;

    let join_bob = sign_room_state_event(
        unsigned_join_event(
            room_id,
            "$join-bob",
            state.last_event_id(),
            BOB_USER_ID,
            BOB_DEVICE_ID,
            state.room_epoch(),
            state.member_epoch() + 1,
        ),
        &bob_key,
    )?;
    state.apply_event(&signers, &join_bob)?;

    let room_outbound = RoomOutboundSession::new(room_id, ALICE_USER_ID, ALICE_DEVICE_ID);
    let room_key = room_outbound.room_key_payload();
    let bob = ExpectedDeviceIdentity::new(BOB_USER_ID, BOB_DEVICE_ID);

    let context = state.build_room_key_share_context(&room_key, bob)?;

    assert!(context.recipient_is_room_member);
    assert_eq!(context.room_epoch, state.room_epoch());
    assert_eq!(context.member_epoch, state.member_epoch());

    Ok(())
}

#[test]
fn kicked_member_cannot_receive_new_room_key_context() -> Result<()> {
    let alice_key = MLDSAIdentityKeyPair::new();
    let bob_key = MLDSAIdentityKeyPair::new();
    let mallory_key = MLDSAIdentityKeyPair::new();
    let signers = trusted_signers(&alice_key, &bob_key, &mallory_key);

    let room_id = "!verified-membership-kick:example.org";
    let mut state = create_verified_room(&signers, &alice_key, room_id)?;

    let invite_bob = sign_room_state_event(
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
        &alice_key,
    )?;
    state.apply_event(&signers, &invite_bob)?;

    let join_bob = sign_room_state_event(
        unsigned_join_event(
            room_id,
            "$join-bob",
            state.last_event_id(),
            BOB_USER_ID,
            BOB_DEVICE_ID,
            state.room_epoch(),
            state.member_epoch() + 1,
        ),
        &bob_key,
    )?;
    state.apply_event(&signers, &join_bob)?;

    let kick_bob = sign_room_state_event(
        unsigned_kick_event(
            room_id,
            "$kick-bob",
            state.last_event_id(),
            ALICE_USER_ID,
            ALICE_DEVICE_ID,
            BOB_USER_ID,
            BOB_DEVICE_ID,
            state.room_epoch(),
            state.member_epoch() + 1,
        ),
        &alice_key,
    )?;
    state.apply_event(&signers, &kick_bob)?;

    let room_outbound = RoomOutboundSession::new(room_id, ALICE_USER_ID, ALICE_DEVICE_ID);
    let room_key = room_outbound.room_key_payload();
    let bob = ExpectedDeviceIdentity::new(BOB_USER_ID, BOB_DEVICE_ID);

    assert!(state.build_room_key_share_context(&room_key, bob).is_err());

    Ok(())
}
