#![cfg(feature = "mlkem-pqcrypto")]

mod common;
use common::e2ee_test_world::*;

use safe_e2ee_core::room_group_policy::{
    ensure_room_key_receive_allowed, reject_forwarded_room_key_unsupported,
    reject_room_key_request_unsupported, RoomKeyReceiveContext, RoomMessageReceiveContext,
    RoomOutboundEncryptContext,
};

fn verified_bob_room_key_share(
    world: &mut AliceBobWorld,
    room_id: &str,
    room_epoch: u64,
    member_epoch: u64,
) -> Result<(
    RoomOutboundSession,
    safe_e2ee_core::room_group_policy::EpochBoundEncryptedRoomKeyForDevice,
)> {
    let trust_owner = TestOwner::new("group-core-upgrade-trust");
    let mut trust_store = TrustStore::load(trust_owner.as_str())?;
    let expected_bob = ExpectedDeviceIdentity::new(BOB_USER_ID, BOB_DEVICE_ID);

    trust_store.verify_or_pin_expected_bundle(expected_bob, &world.bob_bundle)?;
    trust_store.mark_expected_device_verified(expected_bob)?;

    let room_outbound = RoomOutboundSession::new(room_id, ALICE_USER_ID, ALICE_DEVICE_ID);
    let room_key = room_outbound.room_key_payload();
    let share_context = RoomKeyShareContext::from_room_key_payload(
        &room_key,
        expected_bob,
        room_epoch,
        room_epoch,
        member_epoch,
        member_epoch,
        true,
    );

    let mut transport = TestRoomKeyTransport::pq();
    let encrypted = world.e2ee.seal_room_key_for_room_epoch(
        &trust_store,
        RoomKeySharingPolicy::RequireVerified,
        &mut transport,
        &room_key,
        expected_bob,
        &share_context,
    )?;

    drop(trust_store);
    drop(trust_owner);

    Ok((room_outbound, encrypted))
}

#[test]
fn group_core_upgrade_inbound_room_key_policy_rejects_stale_and_unauthorized_contexts() -> Result<()>
{
    let mut world = AliceBobWorld::setup()?;
    let runtime = RuntimeDir::new("group-core-upgrade-room-key-replay");
    let (_room_outbound, encrypted) =
        verified_bob_room_key_share(&mut world, "!group-core-upgrade:example.org", 10, 20)?;

    let receive_context = RoomKeyReceiveContext::from_epoch_bound_event(
        &encrypted, 10, 20,
        true, // sender Alice is a current room member according to app/server state
        true, // recipient Bob is a current room member according to app/server state
        true, // sender Alice device is allowed according to local device/trust policy
    );

    let mut transport = TestRoomKeyTransport::pq();
    let mut replay = ReplayProtectionState::load_from_path(
        "group-core-upgrade-room-key",
        runtime.replay_path("group-core-upgrade-room-key"),
    )?;

    let inbound = world.e2ee.open_room_key_for_room_epoch(
        &mut transport,
        &mut replay,
        &encrypted,
        &receive_context,
    )?;

    assert_eq!(inbound.room_id, encrypted.encrypted.room_id);
    assert_eq!(inbound.session_id, encrypted.encrypted.session_id);
    assert_eq!(inbound.sender_user_id, ALICE_USER_ID);
    assert_eq!(inbound.sender_device_id, ALICE_DEVICE_ID);

    let mut transport = TestRoomKeyTransport::pq();
    assert!(world
        .e2ee
        .open_room_key_for_room_epoch(&mut transport, &mut replay, &encrypted, &receive_context)
        .is_err());

    let mut stale_room = receive_context.clone();
    stale_room.current_room_epoch = 11;
    assert!(ensure_room_key_receive_allowed(&encrypted, &stale_room).is_err());

    let mut stale_member = receive_context.clone();
    stale_member.current_member_epoch = 21;
    assert!(ensure_room_key_receive_allowed(&encrypted, &stale_member).is_err());

    let mut sender_removed = receive_context.clone();
    sender_removed.sender_is_room_member = false;
    assert!(ensure_room_key_receive_allowed(&encrypted, &sender_removed).is_err());

    let mut recipient_removed = receive_context.clone();
    recipient_removed.recipient_is_room_member = false;
    assert!(ensure_room_key_receive_allowed(&encrypted, &recipient_removed).is_err());

    let mut sender_device_revoked = receive_context.clone();
    sender_device_revoked.sender_device_is_allowed = false;
    assert!(ensure_room_key_receive_allowed(&encrypted, &sender_device_revoked).is_err());

    let mut wrong_room = receive_context.clone();
    wrong_room.room_id = "!evil:example.org".to_owned();
    assert!(ensure_room_key_receive_allowed(&encrypted, &wrong_room).is_err());

    Ok(())
}

#[test]
fn group_core_upgrade_room_message_policy_handles_out_of_order_and_rejects_retired_contexts(
) -> Result<()> {
    let mut world = AliceBobWorld::setup()?;
    let runtime = RuntimeDir::new("group-core-upgrade-message-policy");
    let (mut room_outbound, encrypted) =
        verified_bob_room_key_share(&mut world, "!group-core-message:example.org", 30, 40)?;

    let receive_context =
        RoomKeyReceiveContext::from_epoch_bound_event(&encrypted, 30, 40, true, true, true);
    let mut transport = TestRoomKeyTransport::pq();
    let mut replay = ReplayProtectionState::load_from_path(
        "group-core-upgrade-message-policy",
        runtime.replay_path("group-core-upgrade-message-policy"),
    )?;
    let mut inbound = world.e2ee.open_room_key_for_room_epoch(
        &mut transport,
        &mut replay,
        &encrypted,
        &receive_context,
    )?;

    let active_encrypt_context = RoomOutboundEncryptContext::from_outbound_session(
        &room_outbound,
        30,
        30,
        40,
        40,
        true,
        true,
        true,
    );

    let msg0 = world.e2ee.encrypt_room_message_with_policy(
        &mut room_outbound,
        b"group message 0",
        &active_encrypt_context,
    )?;

    let msg0_receive_context =
        RoomMessageReceiveContext::from_envelope(&msg0, 30, 30, 40, 40, true, true, true);
    assert_eq!(
        world
            .e2ee
            .decrypt_room_message_with_policy(&mut inbound, &msg0, &msg0_receive_context)?
            .as_slice(),
        b"group message 0"
    );

    let mut retired_encrypt_context = RoomOutboundEncryptContext::from_outbound_session(
        &room_outbound,
        30,
        30,
        40,
        40,
        true,
        true,
        false,
    );
    assert!(world
        .e2ee
        .encrypt_room_message_with_policy(
            &mut room_outbound,
            b"must not encrypt on retired session",
            &retired_encrypt_context,
        )
        .is_err());

    retired_encrypt_context.session_is_active = true;
    retired_encrypt_context.current_room_epoch = 31;
    assert!(world
        .e2ee
        .encrypt_room_message_with_policy(
            &mut room_outbound,
            b"must not encrypt on stale room epoch",
            &retired_encrypt_context,
        )
        .is_err());

    let active_encrypt_context = RoomOutboundEncryptContext::from_outbound_session(
        &room_outbound,
        30,
        30,
        40,
        40,
        true,
        true,
        true,
    );
    let msg1 = world.e2ee.encrypt_room_message_with_policy(
        &mut room_outbound,
        b"group message 1 late",
        &active_encrypt_context,
    )?;
    let msg2 = world.e2ee.encrypt_room_message_with_policy(
        &mut room_outbound,
        b"group message 2 first",
        &active_encrypt_context,
    )?;

    let msg2_context =
        RoomMessageReceiveContext::from_envelope(&msg2, 30, 30, 40, 40, true, true, true);
    assert_eq!(
        world
            .e2ee
            .decrypt_room_message_with_policy(&mut inbound, &msg2, &msg2_context)?
            .as_slice(),
        b"group message 2 first"
    );

    let msg1_context =
        RoomMessageReceiveContext::from_envelope(&msg1, 30, 30, 40, 40, true, true, true);
    assert_eq!(
        world
            .e2ee
            .decrypt_room_message_with_policy(&mut inbound, &msg1, &msg1_context)?
            .as_slice(),
        b"group message 1 late"
    );

    assert!(world
        .e2ee
        .decrypt_room_message_with_policy(&mut inbound, &msg1, &msg1_context)
        .is_err());

    let msg3 = world.e2ee.encrypt_room_message_with_policy(
        &mut room_outbound,
        b"group message 3 policy target",
        &active_encrypt_context,
    )?;

    let mut sender_removed_context =
        RoomMessageReceiveContext::from_envelope(&msg3, 30, 30, 40, 40, false, true, true);
    assert!(world
        .e2ee
        .decrypt_room_message_with_policy(&mut inbound, &msg3, &sender_removed_context)
        .is_err());

    sender_removed_context.sender_is_room_member = true;
    sender_removed_context.sender_device_is_allowed = false;
    assert!(world
        .e2ee
        .decrypt_room_message_with_policy(&mut inbound, &msg3, &sender_removed_context)
        .is_err());

    sender_removed_context.sender_device_is_allowed = true;
    sender_removed_context.session_is_allowed = false;
    assert!(world
        .e2ee
        .decrypt_room_message_with_policy(&mut inbound, &msg3, &sender_removed_context)
        .is_err());

    Ok(())
}

#[test]
fn group_core_upgrade_key_request_and_forwarded_key_are_fail_closed_until_supported() {
    assert!(reject_room_key_request_unsupported().is_err());
    assert!(reject_forwarded_room_key_unsupported().is_err());

    let e2ee = ProductionE2eeContext::new();
    assert!(e2ee.reject_room_key_request_unsupported().is_err());
    assert!(e2ee.reject_forwarded_room_key_unsupported().is_err());
}
