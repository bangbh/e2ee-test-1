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

fn room_key_and_context(
    room_id: &str,
    recipient: ExpectedDeviceIdentity<'_>,
) -> (RoomOutboundSession, RoomKeyPayload, RoomKeyShareContext) {
    let room_outbound = RoomOutboundSession::new(room_id, ALICE_USER_ID, ALICE_DEVICE_ID);
    let room_key = room_outbound.room_key_payload();
    let context = RoomKeyShareContext::from_room_key_payload(
        &room_key, recipient, 1,    // room_epoch attached to this share
        1,    // current_room_epoch trusted by the sender
        1,    // member/device epoch attached to this share
        1,    // current member/device epoch trusted by the sender
        true, // recipient is currently a room member
    );

    (room_outbound, room_key, context)
}

#[test]
fn verified_device_can_receive_and_use_room_key() -> Result<()> {
    let world = AliceBobWorld::setup()?;
    let (_owner, trust_store) =
        verified_bob_trust_store("p0-room-key-verified", &world.bob_bundle)?;
    let expected_bob = ExpectedDeviceIdentity::new(BOB_USER_ID, BOB_DEVICE_ID);
    let (mut room_outbound, room_key, context) =
        room_key_and_context("!p0-room-key-policy-verified:example.org", expected_bob);

    let mut pq_transport = TestRoomKeyTransport::pq();
    let encrypted_room_key = world.e2ee.seal_room_key_for_room_epoch(
        &trust_store,
        RoomKeySharingPolicy::RequireVerified,
        &mut pq_transport,
        &room_key,
        expected_bob,
        &context,
    )?;

    let mut pq_transport = TestRoomKeyTransport::pq();
    let mut inbound = world.e2ee.open_room_key_from_device(
        &mut pq_transport,
        &encrypted_room_key.encrypted,
        BOB_USER_ID,
        BOB_DEVICE_ID,
    )?;

    let msg = room_outbound.encrypt_next(b"verified device can decrypt")?;
    assert_eq!(
        inbound.decrypt(&msg)?.as_slice(),
        b"verified device can decrypt"
    );

    Ok(())
}

#[test]
fn unverified_device_cannot_receive_room_key_under_require_verified_policy() -> Result<()> {
    let world = AliceBobWorld::setup()?;
    let owner = TestOwner::new("p0-room-key-unverified");
    let mut trust_store = TrustStore::load(owner.as_str())?;
    let expected_bob = ExpectedDeviceIdentity::new(BOB_USER_ID, BOB_DEVICE_ID);

    trust_store.observe_unverified_expected_bundle(expected_bob, &world.bob_bundle)?;

    let (_room_outbound, room_key, context) =
        room_key_and_context("!p0-room-key-policy-unverified:example.org", expected_bob);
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
        .is_err());

    Ok(())
}

#[test]
fn blocked_revoked_and_removed_devices_cannot_receive_room_key() -> Result<()> {
    let world = AliceBobWorld::setup()?;
    let terminal_states = [
        VerificationState::Blocked,
        VerificationState::Revoked,
        VerificationState::Removed,
    ];

    for state in terminal_states {
        let owner = TestOwner::new("p0-room-key-terminal-state");
        let mut trust_store = TrustStore::load(owner.as_str())?;
        let expected_bob = ExpectedDeviceIdentity::new(BOB_USER_ID, BOB_DEVICE_ID);

        trust_store.verify_or_pin_expected_bundle(expected_bob, &world.bob_bundle)?;
        trust_store.mark_expected_device_verified(expected_bob)?;

        match state {
            VerificationState::Blocked => trust_store.block_expected_device(expected_bob)?,
            VerificationState::Revoked => trust_store.revoke_expected_device(expected_bob)?,
            VerificationState::Removed => trust_store.remove_expected_device(expected_bob)?,
            _ => unreachable!("this test only covers terminal negative states"),
        }

        let (_room_outbound, room_key, context) = room_key_and_context(
            "!p0-room-key-policy-terminal-state:example.org",
            expected_bob,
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
            .is_err());
    }

    Ok(())
}

#[test]
fn room_key_for_bob_phone_cannot_be_opened_by_wrong_recipient_context() -> Result<()> {
    let world = AliceBobWorld::setup()?;
    let (_owner, trust_store) =
        verified_bob_trust_store("p0-room-key-wrong-recipient", &world.bob_bundle)?;
    let expected_bob = ExpectedDeviceIdentity::new(BOB_USER_ID, BOB_DEVICE_ID);
    let (_room_outbound, room_key, context) = room_key_and_context(
        "!p0-room-key-policy-wrong-recipient:example.org",
        expected_bob,
    );

    let mut pq_transport = TestRoomKeyTransport::pq();
    let encrypted_room_key = world.e2ee.seal_room_key_for_room_epoch(
        &trust_store,
        RoomKeySharingPolicy::RequireVerified,
        &mut pq_transport,
        &room_key,
        expected_bob,
        &context,
    )?;

    // Same user, different device must not inherit the target device's room key.
    let mut pq_transport = TestRoomKeyTransport::pq();
    assert!(world
        .e2ee
        .open_room_key_from_device(
            &mut pq_transport,
            &encrypted_room_key.encrypted,
            BOB_USER_ID,
            "BOB_LAPTOP",
        )
        .is_err());

    // Different user, same device id must not satisfy recipient binding.
    let mut pq_transport = TestRoomKeyTransport::pq();
    assert!(world
        .e2ee
        .open_room_key_from_device(
            &mut pq_transport,
            &encrypted_room_key.encrypted,
            "@carol:example.org",
            BOB_DEVICE_ID,
        )
        .is_err());

    // Fully different attacker identity must not open Bob's encrypted room key.
    let mut pq_transport = TestRoomKeyTransport::pq();
    assert!(world
        .e2ee
        .open_room_key_from_device(
            &mut pq_transport,
            &encrypted_room_key.encrypted,
            MALLORY_USER_ID,
            MALLORY_DEVICE_ID,
        )
        .is_err());

    Ok(())
}

#[test]
fn non_pq_transport_cannot_seal_room_key_when_policy_requires_pq() -> Result<()> {
    let world = AliceBobWorld::setup()?;
    let (_owner, trust_store) = verified_bob_trust_store("p0-room-key-non-pq", &world.bob_bundle)?;
    let expected_bob = ExpectedDeviceIdentity::new(BOB_USER_ID, BOB_DEVICE_ID);
    let (_room_outbound, room_key, context) =
        room_key_and_context("!p0-room-key-policy-non-pq:example.org", expected_bob);

    let mut non_pq_transport = TestRoomKeyTransport::non_pq();

    assert!(world
        .e2ee
        .seal_room_key_for_room_epoch(
            &trust_store,
            RoomKeySharingPolicy::RequireVerified,
            &mut non_pq_transport,
            &room_key,
            expected_bob,
            &context,
        )
        .is_err());

    Ok(())
}

#[test]
fn replayed_room_key_event_is_rejected_before_session_reinstall() -> Result<()> {
    let world = AliceBobWorld::setup()?;
    let (_owner, trust_store) = verified_bob_trust_store("p0-room-key-replay", &world.bob_bundle)?;
    let expected_bob = ExpectedDeviceIdentity::new(BOB_USER_ID, BOB_DEVICE_ID);
    let (mut room_outbound, room_key, context) =
        room_key_and_context("!p0-room-key-policy-replay:example.org", expected_bob);

    let mut pq_transport = TestRoomKeyTransport::pq();
    let encrypted_room_key = world.e2ee.seal_room_key_for_room_epoch(
        &trust_store,
        RoomKeySharingPolicy::RequireVerified,
        &mut pq_transport,
        &room_key,
        expected_bob,
        &context,
    )?;

    let mut replay = ReplayProtectionState::load_from_path(
        "bob-room-key-replay",
        world._runtime.replay_path("bob-room-key-replay"),
    )?;

    let mut pq_transport = TestRoomKeyTransport::pq();
    let mut inbound = world.e2ee.open_room_key_from_device_replay_protected(
        &mut pq_transport,
        &mut replay,
        &encrypted_room_key.encrypted,
        BOB_USER_ID,
        BOB_DEVICE_ID,
    )?;

    let msg = room_outbound.encrypt_next(b"room key replay guard keeps session monotonic")?;
    assert_eq!(
        inbound.decrypt(&msg)?.as_slice(),
        b"room key replay guard keeps session monotonic"
    );

    let mut pq_transport = TestRoomKeyTransport::pq();
    assert!(world
        .e2ee
        .open_room_key_from_device_replay_protected(
            &mut pq_transport,
            &mut replay,
            &encrypted_room_key.encrypted,
            BOB_USER_ID,
            BOB_DEVICE_ID,
        )
        .is_err());

    Ok(())
}
