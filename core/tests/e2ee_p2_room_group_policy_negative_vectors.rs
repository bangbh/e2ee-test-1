#![cfg(feature = "mlkem-pqcrypto")]

mod common;
use common::e2ee_test_world::*;

use safe_e2ee_core::{
    e2ee_policy::E2eePolicy,
    room_group_policy::{
        decide_room_key_share, decrypt_room_message_with_policy, encrypt_room_message_with_policy,
        ensure_room_key_receive_allowed, ensure_room_key_share_allowed,
        ensure_room_message_receive_allowed, ensure_room_outbound_encrypt_allowed,
        open_room_key_for_room_epoch, EpochBoundEncryptedRoomKeyForDevice, RoomKeyReceiveContext,
        RoomKeyShareDecision, RoomKeyWithheldReason, RoomMessageReceiveContext,
        RoomOutboundEncryptContext,
    },
    room_session::RoomInboundSession,
};

const ROOM_ID: &str = "!p2-room-group-policy:example.org";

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

fn room_key_fixture(room_id: &str) -> (RoomOutboundSession, RoomKeyPayload) {
    let room_outbound = RoomOutboundSession::new(room_id, ALICE_USER_ID, ALICE_DEVICE_ID);
    let room_key = room_outbound.room_key_payload();
    (room_outbound, room_key)
}

fn share_context_for(
    room_key: &RoomKeyPayload,
    recipient: ExpectedDeviceIdentity<'_>,
) -> RoomKeyShareContext {
    RoomKeyShareContext::from_room_key_payload(room_key, recipient, 7, 7, 11, 11, true)
}

fn verified_room_key_event(
    owner_prefix: &str,
    world: &AliceBobWorld,
    room_key: &RoomKeyPayload,
) -> Result<(TestOwner, EpochBoundEncryptedRoomKeyForDevice)> {
    let (owner, trust_store) = verified_bob_trust_store(owner_prefix, &world.bob_bundle)?;
    let expected_bob = ExpectedDeviceIdentity::new(BOB_USER_ID, BOB_DEVICE_ID);
    let context = share_context_for(room_key, expected_bob).with_room_state_hash([42u8; 32]);
    let mut transport = TestRoomKeyTransport::pq();

    let encrypted = world.e2ee.seal_room_key_for_room_epoch(
        &trust_store,
        RoomKeySharingPolicy::RequireVerified,
        &mut transport,
        room_key,
        expected_bob,
        &context,
    )?;

    Ok((owner, encrypted))
}

fn receive_context_for(encrypted: &EpochBoundEncryptedRoomKeyForDevice) -> RoomKeyReceiveContext {
    RoomKeyReceiveContext::from_epoch_bound_event_with_state_hash(
        encrypted,
        encrypted.room_epoch,
        encrypted.member_epoch,
        encrypted.room_state_hash,
        true,
        true,
        true,
    )
}

fn message_receive_context_for(envelope: &RoomMessageEnvelope) -> RoomMessageReceiveContext {
    RoomMessageReceiveContext::from_envelope(envelope, 7, 7, 11, 11, true, true, true)
}

fn outbound_encrypt_context_for(session: &RoomOutboundSession) -> RoomOutboundEncryptContext {
    RoomOutboundEncryptContext::from_outbound_session(session, 7, 7, 11, 11, true, true, true)
}

#[test]
fn room_key_share_decision_reports_specific_withheld_reasons() -> Result<()> {
    let world = AliceBobWorld::setup()?;
    let (_owner, trust_store) =
        verified_bob_trust_store("p2-room-share-reasons", &world.bob_bundle)?;
    let expected_bob = ExpectedDeviceIdentity::new(BOB_USER_ID, BOB_DEVICE_ID);
    let (_room_outbound, room_key) = room_key_fixture(ROOM_ID);
    let valid_context = share_context_for(&room_key, expected_bob);

    let decision = decide_room_key_share(
        &trust_store,
        RoomKeySharingPolicy::RequireVerified,
        &room_key,
        expected_bob,
        &valid_context,
        false,
    );
    assert_eq!(
        decision,
        RoomKeyShareDecision::Withheld {
            reason: RoomKeyWithheldReason::NonPqTransport,
        }
    );

    let mut non_member_context = valid_context.clone();
    non_member_context.recipient_is_room_member = false;
    let decision = decide_room_key_share(
        &trust_store,
        RoomKeySharingPolicy::RequireVerified,
        &room_key,
        expected_bob,
        &non_member_context,
        true,
    );
    assert_eq!(
        decision,
        RoomKeyShareDecision::Withheld {
            reason: RoomKeyWithheldReason::NotRoomMember,
        }
    );

    let mut stale_room_context = valid_context.clone();
    stale_room_context.current_room_epoch += 1;
    let decision = decide_room_key_share(
        &trust_store,
        RoomKeySharingPolicy::RequireVerified,
        &room_key,
        expected_bob,
        &stale_room_context,
        true,
    );
    assert_eq!(
        decision,
        RoomKeyShareDecision::Withheld {
            reason: RoomKeyWithheldReason::StaleRoomEpoch,
        }
    );

    let mut stale_member_context = valid_context.clone();
    stale_member_context.current_member_epoch += 1;
    let decision = decide_room_key_share(
        &trust_store,
        RoomKeySharingPolicy::RequireVerified,
        &room_key,
        expected_bob,
        &stale_member_context,
        true,
    );
    assert_eq!(
        decision,
        RoomKeyShareDecision::Withheld {
            reason: RoomKeyWithheldReason::StaleMemberEpoch,
        }
    );

    Ok(())
}

#[test]
fn room_key_share_rejects_wrong_room_session_sender_and_recipient_contexts() -> Result<()> {
    let world = AliceBobWorld::setup()?;
    let (_owner, trust_store) =
        verified_bob_trust_store("p2-room-share-context", &world.bob_bundle)?;
    let expected_bob = ExpectedDeviceIdentity::new(BOB_USER_ID, BOB_DEVICE_ID);
    let (_room_outbound, room_key) = room_key_fixture(ROOM_ID);
    let valid_context = share_context_for(&room_key, expected_bob);

    let mut wrong_room = valid_context.clone();
    wrong_room.room_id = "!attacker-room:example.org".to_owned();
    assert!(ensure_room_key_share_allowed(
        &trust_store,
        RoomKeySharingPolicy::RequireVerified,
        &room_key,
        expected_bob,
        &wrong_room,
        true,
    )
    .is_err());

    let mut wrong_session = valid_context.clone();
    wrong_session.session_id = "attacker-session".to_owned();
    assert!(ensure_room_key_share_allowed(
        &trust_store,
        RoomKeySharingPolicy::RequireVerified,
        &room_key,
        expected_bob,
        &wrong_session,
        true,
    )
    .is_err());

    let mut wrong_sender = valid_context.clone();
    wrong_sender.sender_device_id = MALLORY_DEVICE_ID.to_owned();
    assert!(ensure_room_key_share_allowed(
        &trust_store,
        RoomKeySharingPolicy::RequireVerified,
        &room_key,
        expected_bob,
        &wrong_sender,
        true,
    )
    .is_err());

    let mut wrong_recipient = valid_context;
    wrong_recipient.recipient_device_id = MALLORY_DEVICE_ID.to_owned();
    assert!(ensure_room_key_share_allowed(
        &trust_store,
        RoomKeySharingPolicy::RequireVerified,
        &room_key,
        expected_bob,
        &wrong_recipient,
        true,
    )
    .is_err());

    Ok(())
}

#[test]
fn room_key_receive_rejects_stale_membership_and_device_contexts_before_open() -> Result<()> {
    let world = AliceBobWorld::setup()?;
    let (_room_outbound, room_key) = room_key_fixture(ROOM_ID);
    let (_owner, encrypted) =
        verified_room_key_event("p2-room-receive-context", &world, &room_key)?;
    let valid_context = receive_context_for(&encrypted);

    let mut sender_not_member = valid_context.clone();
    sender_not_member.sender_is_room_member = false;
    assert!(ensure_room_key_receive_allowed(&encrypted, &sender_not_member).is_err());

    let mut recipient_not_member = valid_context.clone();
    recipient_not_member.recipient_is_room_member = false;
    assert!(ensure_room_key_receive_allowed(&encrypted, &recipient_not_member).is_err());

    let mut sender_device_disallowed = valid_context.clone();
    sender_device_disallowed.sender_device_is_allowed = false;
    assert!(ensure_room_key_receive_allowed(&encrypted, &sender_device_disallowed).is_err());

    let mut stale_room_epoch = valid_context.clone();
    stale_room_epoch.current_room_epoch += 1;
    assert!(ensure_room_key_receive_allowed(&encrypted, &stale_room_epoch).is_err());

    let mut stale_member_epoch = valid_context.clone();
    stale_member_epoch.current_member_epoch += 1;
    assert!(ensure_room_key_receive_allowed(&encrypted, &stale_member_epoch).is_err());

    let mut wrong_state_hash = valid_context.clone();
    wrong_state_hash.current_room_state_hash = Some([7u8; 32]);
    assert!(ensure_room_key_receive_allowed(&encrypted, &wrong_state_hash).is_err());

    Ok(())
}

#[test]
fn room_key_receive_rejects_wrong_room_session_sender_and_recipient_metadata() -> Result<()> {
    let world = AliceBobWorld::setup()?;
    let (_room_outbound, room_key) = room_key_fixture(ROOM_ID);
    let (_owner, encrypted) =
        verified_room_key_event("p2-room-receive-metadata", &world, &room_key)?;
    let valid_context = receive_context_for(&encrypted);

    let mut wrong_room = valid_context.clone();
    wrong_room.room_id = "!wrong-room:example.org".to_owned();
    assert!(ensure_room_key_receive_allowed(&encrypted, &wrong_room).is_err());

    let mut wrong_session = valid_context.clone();
    wrong_session.session_id = "wrong-session".to_owned();
    assert!(ensure_room_key_receive_allowed(&encrypted, &wrong_session).is_err());

    let mut wrong_sender = valid_context.clone();
    wrong_sender.sender_device_id = MALLORY_DEVICE_ID.to_owned();
    assert!(ensure_room_key_receive_allowed(&encrypted, &wrong_sender).is_err());

    let mut wrong_recipient = valid_context;
    wrong_recipient.recipient_device_id = MALLORY_DEVICE_ID.to_owned();
    assert!(ensure_room_key_receive_allowed(&encrypted, &wrong_recipient).is_err());

    Ok(())
}

#[test]
fn room_key_open_with_epoch_policy_rejects_replayed_or_stale_epoch_event() -> Result<()> {
    let world = AliceBobWorld::setup()?;
    let (_room_outbound, room_key) = room_key_fixture(ROOM_ID);
    let (_owner, encrypted) = verified_room_key_event("p2-room-key-open-stale", &world, &room_key)?;

    let valid_context = receive_context_for(&encrypted);
    let mut transport = TestRoomKeyTransport::pq();
    let _inbound = open_room_key_for_room_epoch(
        E2eePolicy::production(),
        &mut transport,
        &encrypted,
        &valid_context,
    )?;

    let mut stale_context = valid_context;
    stale_context.current_member_epoch += 1;
    let mut transport = TestRoomKeyTransport::pq();
    assert!(open_room_key_for_room_epoch(
        E2eePolicy::production(),
        &mut transport,
        &encrypted,
        &stale_context,
    )
    .is_err());

    Ok(())
}

#[test]
fn room_message_receive_policy_rejects_invalid_sender_epoch_and_session_state() -> Result<()> {
    let mut outbound = RoomOutboundSession::new(ROOM_ID, ALICE_USER_ID, ALICE_DEVICE_ID);
    let room_key = outbound.room_key_payload();
    let mut inbound = RoomInboundSession::from_room_key_payload(room_key);
    let envelope = outbound.encrypt_next(b"room message policy")?;
    let valid_context = message_receive_context_for(&envelope);

    assert_eq!(
        decrypt_room_message_with_policy(&mut inbound, &envelope, &valid_context)?.as_slice(),
        b"room message policy"
    );

    let mut wrong_room = valid_context.clone();
    wrong_room.room_id = "!wrong-room:example.org".to_owned();
    assert!(ensure_room_message_receive_allowed(&envelope, &wrong_room).is_err());

    let mut sender_not_member = valid_context.clone();
    sender_not_member.sender_is_room_member = false;
    assert!(ensure_room_message_receive_allowed(&envelope, &sender_not_member).is_err());

    let mut sender_device_disallowed = valid_context.clone();
    sender_device_disallowed.sender_device_is_allowed = false;
    assert!(ensure_room_message_receive_allowed(&envelope, &sender_device_disallowed).is_err());

    let mut retired_session = valid_context.clone();
    retired_session.session_is_allowed = false;
    assert!(ensure_room_message_receive_allowed(&envelope, &retired_session).is_err());

    let mut stale_epoch = valid_context;
    stale_epoch.current_member_epoch += 1;
    assert!(ensure_room_message_receive_allowed(&envelope, &stale_epoch).is_err());

    Ok(())
}

#[test]
fn room_message_replay_is_rejected_after_policy_allows_first_decrypt() -> Result<()> {
    let mut outbound = RoomOutboundSession::new(ROOM_ID, ALICE_USER_ID, ALICE_DEVICE_ID);
    let room_key = outbound.room_key_payload();
    let mut inbound = RoomInboundSession::from_room_key_payload(room_key);
    let envelope = outbound.encrypt_next(b"first decrypt only")?;
    let context = message_receive_context_for(&envelope);

    assert_eq!(
        decrypt_room_message_with_policy(&mut inbound, &envelope, &context)?.as_slice(),
        b"first decrypt only"
    );

    assert!(decrypt_room_message_with_policy(&mut inbound, &envelope, &context).is_err());

    Ok(())
}

#[test]
fn outbound_room_message_policy_rejects_retired_session_and_stale_membership() -> Result<()> {
    let mut outbound = RoomOutboundSession::new(ROOM_ID, ALICE_USER_ID, ALICE_DEVICE_ID);
    let valid_context = outbound_encrypt_context_for(&outbound);

    let encrypted =
        encrypt_room_message_with_policy(&mut outbound, b"valid outbound", &valid_context)?;
    assert_eq!(encrypted.room_id, ROOM_ID);

    let mut inactive_session = outbound_encrypt_context_for(&outbound);
    inactive_session.session_is_active = false;
    assert!(ensure_room_outbound_encrypt_allowed(&outbound, &inactive_session).is_err());

    let mut sender_not_member = outbound_encrypt_context_for(&outbound);
    sender_not_member.sender_is_room_member = false;
    assert!(ensure_room_outbound_encrypt_allowed(&outbound, &sender_not_member).is_err());

    let mut sender_device_disallowed = outbound_encrypt_context_for(&outbound);
    sender_device_disallowed.sender_device_is_allowed = false;
    assert!(ensure_room_outbound_encrypt_allowed(&outbound, &sender_device_disallowed).is_err());

    let mut stale_room_epoch = outbound_encrypt_context_for(&outbound);
    stale_room_epoch.current_room_epoch += 1;
    assert!(ensure_room_outbound_encrypt_allowed(&outbound, &stale_room_epoch).is_err());

    let mut wrong_room = outbound_encrypt_context_for(&outbound);
    wrong_room.room_id = "!wrong-room:example.org".to_owned();
    assert!(ensure_room_outbound_encrypt_allowed(&outbound, &wrong_room).is_err());

    Ok(())
}
