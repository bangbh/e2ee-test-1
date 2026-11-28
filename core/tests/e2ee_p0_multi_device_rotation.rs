#![cfg(feature = "mlkem-pqcrypto")]

mod common;
use common::e2ee_test_world::*;

const BOB_LAPTOP_DEVICE_ID: &str = "BOB_LAPTOP";
const BOB_ROTATED_PHONE_DEVICE_ID: &str = "BOB_PHONE_ROTATED";

fn room_key_and_context(
    room_id: &str,
    recipient: ExpectedDeviceIdentity<'_>,
) -> (RoomOutboundSession, RoomKeyPayload, RoomKeyShareContext) {
    let room_outbound = RoomOutboundSession::new(room_id, ALICE_USER_ID, ALICE_DEVICE_ID);
    let room_key = room_outbound.room_key_payload();
    let context = RoomKeyShareContext::from_room_key_payload(
        &room_key, recipient, 1,    // room_epoch attached to this share
        1,    // current_room_epoch known by Alice
        1,    // member/device epoch attached to this share
        1,    // current member/device epoch known by Alice
        true, // recipient is currently a room member
    );

    (room_outbound, room_key, context)
}

fn assert_room_key_share_allowed(
    e2ee: &ProductionE2eeContext,
    trust_store: &TrustStore,
    recipient: ExpectedDeviceIdentity<'_>,
    room_id: &str,
) -> Result<()> {
    let (_room_outbound, room_key, context) = room_key_and_context(room_id, recipient);
    let mut pq_transport = TestRoomKeyTransport::pq();

    e2ee.seal_room_key_for_room_epoch(
        trust_store,
        RoomKeySharingPolicy::RequireVerified,
        &mut pq_transport,
        &room_key,
        recipient,
        &context,
    )?;

    Ok(())
}

fn assert_room_key_share_rejected(
    e2ee: &ProductionE2eeContext,
    trust_store: &TrustStore,
    recipient: ExpectedDeviceIdentity<'_>,
    room_id: &str,
) {
    let (_room_outbound, room_key, context) = room_key_and_context(room_id, recipient);
    let mut pq_transport = TestRoomKeyTransport::pq();

    assert!(e2ee
        .seal_room_key_for_room_epoch(
            trust_store,
            RoomKeySharingPolicy::RequireVerified,
            &mut pq_transport,
            &room_key,
            recipient,
            &context,
        )
        .is_err());
}

#[test]
fn same_user_unverified_second_device_does_not_inherit_verified_phone_trust() -> Result<()> {
    let world = AliceBobWorld::setup()?;
    let bob_laptop = create_device(BOB_USER_ID, BOB_LAPTOP_DEVICE_ID)?;

    let owner = TestOwner::new("p0-multi-device-no-trust-inheritance");
    let mut trust_store = TrustStore::load(owner.as_str())?;

    let expected_bob_phone = ExpectedDeviceIdentity::new(BOB_USER_ID, BOB_DEVICE_ID);
    let expected_bob_laptop = ExpectedDeviceIdentity::new(BOB_USER_ID, BOB_LAPTOP_DEVICE_ID);

    // Bob's phone is verified and may receive room keys.
    trust_store.verify_or_pin_expected_bundle(expected_bob_phone, &world.bob_bundle)?;
    trust_store.mark_expected_device_verified(expected_bob_phone)?;

    // Bob's laptop is only observed. Same user does not imply same trust state.
    trust_store.observe_unverified_expected_bundle(expected_bob_laptop, &bob_laptop.bundle)?;

    assert_room_key_share_allowed(
        &world.e2ee,
        &trust_store,
        expected_bob_phone,
        "!p0-multi-device-phone-ok:example.org",
    )?;

    assert_room_key_share_rejected(
        &world.e2ee,
        &trust_store,
        expected_bob_laptop,
        "!p0-multi-device-laptop-unverified:example.org",
    );

    Ok(())
}

#[test]
fn newly_added_device_can_receive_room_key_only_after_explicit_verification() -> Result<()> {
    let world = AliceBobWorld::setup()?;
    let bob_laptop = create_device(BOB_USER_ID, BOB_LAPTOP_DEVICE_ID)?;

    let owner = TestOwner::new("p0-new-device-explicit-verification");
    let mut trust_store = TrustStore::load(owner.as_str())?;

    let expected_bob_phone = ExpectedDeviceIdentity::new(BOB_USER_ID, BOB_DEVICE_ID);
    let expected_bob_laptop = ExpectedDeviceIdentity::new(BOB_USER_ID, BOB_LAPTOP_DEVICE_ID);

    trust_store.verify_or_pin_expected_bundle(expected_bob_phone, &world.bob_bundle)?;
    trust_store.mark_expected_device_verified(expected_bob_phone)?;

    trust_store.observe_unverified_expected_bundle(expected_bob_laptop, &bob_laptop.bundle)?;

    assert_room_key_share_rejected(
        &world.e2ee,
        &trust_store,
        expected_bob_laptop,
        "!p0-new-device-before-verify:example.org",
    );

    // Only an explicit verification step promotes the new device to room-key eligible.
    trust_store.mark_expected_device_verified(expected_bob_laptop)?;

    assert_room_key_share_allowed(
        &world.e2ee,
        &trust_store,
        expected_bob_laptop,
        "!p0-new-device-after-verify:example.org",
    )?;

    Ok(())
}

#[test]
fn revoked_old_device_remains_rejected_after_new_rotated_device_is_verified() -> Result<()> {
    let world = AliceBobWorld::setup()?;
    let bob_rotated_phone = create_device(BOB_USER_ID, BOB_ROTATED_PHONE_DEVICE_ID)?;

    let owner = TestOwner::new("p0-device-rotation-old-revoked-new-verified");
    let mut trust_store = TrustStore::load(owner.as_str())?;

    let expected_old_phone = ExpectedDeviceIdentity::new(BOB_USER_ID, BOB_DEVICE_ID);
    let expected_new_phone = ExpectedDeviceIdentity::new(BOB_USER_ID, BOB_ROTATED_PHONE_DEVICE_ID);

    trust_store.verify_or_pin_expected_bundle(expected_old_phone, &world.bob_bundle)?;
    trust_store.mark_expected_device_verified(expected_old_phone)?;
    trust_store.revoke_expected_device(expected_old_phone)?;

    assert_room_key_share_rejected(
        &world.e2ee,
        &trust_store,
        expected_old_phone,
        "!p0-rotation-old-revoked:example.org",
    );

    trust_store.verify_or_pin_expected_bundle(expected_new_phone, &bob_rotated_phone.bundle)?;
    trust_store.mark_expected_device_verified(expected_new_phone)?;

    assert_room_key_share_allowed(
        &world.e2ee,
        &trust_store,
        expected_new_phone,
        "!p0-rotation-new-verified:example.org",
    )?;

    // Re-verifying the new device must not resurrect the revoked old device.
    assert_eq!(
        trust_store.verification_state_for(expected_old_phone)?,
        VerificationState::Revoked
    );
    assert_room_key_share_rejected(
        &world.e2ee,
        &trust_store,
        expected_old_phone,
        "!p0-rotation-old-still-revoked:example.org",
    );

    Ok(())
}

#[test]
fn same_user_same_device_silent_key_replacement_is_rejected() -> Result<()> {
    let world = AliceBobWorld::setup()?;
    let bob_replacement_same_device = create_device(BOB_USER_ID, BOB_DEVICE_ID)?;

    let owner = TestOwner::new("p0-same-device-silent-key-replacement");
    let mut trust_store = TrustStore::load(owner.as_str())?;

    let expected_bob_phone = ExpectedDeviceIdentity::new(BOB_USER_ID, BOB_DEVICE_ID);

    trust_store.verify_or_pin_expected_bundle(expected_bob_phone, &world.bob_bundle)?;
    trust_store.mark_expected_device_verified(expected_bob_phone)?;

    // A different key for the same user/device tuple is not a harmless update.
    // It must require an explicit rotation/recovery flow rather than silent TOFU overwrite.
    assert!(trust_store
        .observe_unverified_expected_bundle(expected_bob_phone, &bob_replacement_same_device.bundle)
        .is_err());
    assert!(trust_store
        .verify_or_pin_expected_bundle(expected_bob_phone, &bob_replacement_same_device.bundle)
        .is_err());

    assert_eq!(
        trust_store.verification_state_for(expected_bob_phone)?,
        VerificationState::Verified
    );
    assert_room_key_share_allowed(
        &world.e2ee,
        &trust_store,
        expected_bob_phone,
        "!p0-same-device-original-still-valid:example.org",
    )?;

    Ok(())
}

#[test]
fn room_key_for_one_verified_device_cannot_be_opened_as_another_verified_device() -> Result<()> {
    let world = AliceBobWorld::setup()?;
    let bob_laptop = create_device(BOB_USER_ID, BOB_LAPTOP_DEVICE_ID)?;

    let owner = TestOwner::new("p0-multi-device-recipient-binding");
    let mut trust_store = TrustStore::load(owner.as_str())?;

    let expected_bob_phone = ExpectedDeviceIdentity::new(BOB_USER_ID, BOB_DEVICE_ID);
    let expected_bob_laptop = ExpectedDeviceIdentity::new(BOB_USER_ID, BOB_LAPTOP_DEVICE_ID);

    trust_store.verify_or_pin_expected_bundle(expected_bob_phone, &world.bob_bundle)?;
    trust_store.mark_expected_device_verified(expected_bob_phone)?;
    trust_store.verify_or_pin_expected_bundle(expected_bob_laptop, &bob_laptop.bundle)?;
    trust_store.mark_expected_device_verified(expected_bob_laptop)?;

    let (mut room_outbound, room_key, context) = room_key_and_context(
        "!p0-multi-device-recipient-binding:example.org",
        expected_bob_phone,
    );
    let mut pq_transport = TestRoomKeyTransport::pq();
    let encrypted_for_phone = world.e2ee.seal_room_key_for_room_epoch(
        &trust_store,
        RoomKeySharingPolicy::RequireVerified,
        &mut pq_transport,
        &room_key,
        expected_bob_phone,
        &context,
    )?;

    let mut pq_transport = TestRoomKeyTransport::pq();
    let mut phone_inbound = world.e2ee.open_room_key_from_device(
        &mut pq_transport,
        &encrypted_for_phone.encrypted,
        BOB_USER_ID,
        BOB_DEVICE_ID,
    )?;

    let mut pq_transport = TestRoomKeyTransport::pq();
    assert!(world
        .e2ee
        .open_room_key_from_device(
            &mut pq_transport,
            &encrypted_for_phone.encrypted,
            BOB_USER_ID,
            BOB_LAPTOP_DEVICE_ID,
        )
        .is_err());

    let msg = room_outbound.encrypt_next(b"room key is bound to Bob phone")?;
    assert_eq!(
        phone_inbound.decrypt(&msg)?.as_slice(),
        b"room key is bound to Bob phone"
    );

    Ok(())
}
