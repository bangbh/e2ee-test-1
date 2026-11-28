#![cfg(feature = "mlkem-pqcrypto")]

mod common;
use common::e2ee_test_world::*;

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

fn assert_room_key_share_is_rejected_for_context(
    owner_prefix: &str,
    context: RoomKeyShareContext,
    room_key: &RoomKeyPayload,
    world: &AliceBobWorld,
) -> Result<()> {
    let (_owner, trust_store) = verified_bob_trust_store(owner_prefix, &world.bob_bundle)?;
    let expected_bob = ExpectedDeviceIdentity::new(BOB_USER_ID, BOB_DEVICE_ID);
    let mut pq_transport = TestRoomKeyTransport::pq();

    assert!(world
        .e2ee
        .seal_room_key_for_room_epoch(
            &trust_store,
            RoomKeySharingPolicy::RequireVerified,
            &mut pq_transport,
            room_key,
            expected_bob,
            &context,
        )
        .is_err());

    Ok(())
}

#[test]
fn room_key_share_is_allowed_when_room_and_member_epochs_are_current() -> Result<()> {
    let world = AliceBobWorld::setup()?;
    let (_owner, trust_store) = verified_bob_trust_store("p0-room-epoch-valid", &world.bob_bundle)?;
    let expected_bob = ExpectedDeviceIdentity::new(BOB_USER_ID, BOB_DEVICE_ID);

    let room_outbound = RoomOutboundSession::new(
        "!p0-room-epoch-valid:example.org",
        ALICE_USER_ID,
        ALICE_DEVICE_ID,
    );
    let room_key = room_outbound.room_key_payload();
    let context = RoomKeyShareContext::from_room_key_payload(
        &room_key,
        expected_bob,
        2,    // room_epoch attached to this share
        2,    // current room epoch known by Alice
        8,    // member/device epoch attached to this share
        8,    // current member/device epoch known by Alice
        true, // Bob is still a room member
    );

    let mut pq_transport = TestRoomKeyTransport::pq();
    assert!(world
        .e2ee
        .seal_room_key_for_room_epoch(
            &trust_store,
            RoomKeySharingPolicy::RequireVerified,
            &mut pq_transport,
            &room_key,
            expected_bob,
            &context,
        )
        .is_ok());

    Ok(())
}

#[test]
fn stale_room_epoch_cannot_receive_room_key() -> Result<()> {
    let world = AliceBobWorld::setup()?;
    let expected_bob = ExpectedDeviceIdentity::new(BOB_USER_ID, BOB_DEVICE_ID);

    let room_outbound = RoomOutboundSession::new(
        "!p0-room-epoch-stale-room:example.org",
        ALICE_USER_ID,
        ALICE_DEVICE_ID,
    );
    let room_key = room_outbound.room_key_payload();
    let stale_room_context = RoomKeyShareContext::from_room_key_payload(
        &room_key,
        expected_bob,
        1, // stale room epoch attached to this share
        2, // current room epoch is newer
        8, // member epoch is otherwise current
        8,
        true,
    );

    assert_room_key_share_is_rejected_for_context(
        "p0-room-epoch-stale-room",
        stale_room_context,
        &room_key,
        &world,
    )
}

#[test]
fn stale_member_epoch_cannot_receive_room_key() -> Result<()> {
    let world = AliceBobWorld::setup()?;
    let expected_bob = ExpectedDeviceIdentity::new(BOB_USER_ID, BOB_DEVICE_ID);

    let room_outbound = RoomOutboundSession::new(
        "!p0-room-epoch-stale-member:example.org",
        ALICE_USER_ID,
        ALICE_DEVICE_ID,
    );
    let room_key = room_outbound.room_key_payload();
    let stale_member_context = RoomKeyShareContext::from_room_key_payload(
        &room_key,
        expected_bob,
        2, // room epoch is current
        2,
        7, // stale member/device epoch attached to this share
        8, // current member/device epoch is newer
        true,
    );

    assert_room_key_share_is_rejected_for_context(
        "p0-room-epoch-stale-member",
        stale_member_context,
        &room_key,
        &world,
    )
}

#[test]
fn removed_or_non_member_recipient_cannot_receive_room_key_even_if_device_is_verified() -> Result<()>
{
    let world = AliceBobWorld::setup()?;
    let expected_bob = ExpectedDeviceIdentity::new(BOB_USER_ID, BOB_DEVICE_ID);

    let room_outbound = RoomOutboundSession::new(
        "!p0-room-epoch-non-member:example.org",
        ALICE_USER_ID,
        ALICE_DEVICE_ID,
    );
    let room_key = room_outbound.room_key_payload();
    let non_member_context = RoomKeyShareContext::from_room_key_payload(
        &room_key,
        expected_bob,
        2, // room epoch is current
        2,
        8, // member epoch is current
        8,
        false, // Bob is no longer a member of this room
    );

    assert_room_key_share_is_rejected_for_context(
        "p0-room-epoch-non-member",
        non_member_context,
        &room_key,
        &world,
    )
}

#[test]
fn future_or_mismatched_epoch_values_are_not_accepted_as_current_state() -> Result<()> {
    let world = AliceBobWorld::setup()?;
    let expected_bob = ExpectedDeviceIdentity::new(BOB_USER_ID, BOB_DEVICE_ID);

    let room_outbound = RoomOutboundSession::new(
        "!p0-room-epoch-future-mismatch:example.org",
        ALICE_USER_ID,
        ALICE_DEVICE_ID,
    );
    let room_key = room_outbound.room_key_payload();

    let future_room_context = RoomKeyShareContext::from_room_key_payload(
        &room_key,
        expected_bob,
        3, // share claims a future room epoch not equal to current trusted epoch
        2,
        8,
        8,
        true,
    );
    assert_room_key_share_is_rejected_for_context(
        "p0-room-epoch-future-room",
        future_room_context,
        &room_key,
        &world,
    )?;

    let future_member_context = RoomKeyShareContext::from_room_key_payload(
        &room_key,
        expected_bob,
        2,
        2,
        9, // share claims a future member epoch not equal to current trusted epoch
        8,
        true,
    );
    assert_room_key_share_is_rejected_for_context(
        "p0-room-epoch-future-member",
        future_member_context,
        &room_key,
        &world,
    )?;

    Ok(())
}
