#![cfg(feature = "mlkem-pqcrypto")]

//! P0 concurrency/race-shaped E2EE tests.
//!
//! These tests avoid relying on OS thread scheduling. Instead, they model the
//! dangerous interleavings directly by preparing two decrypt/encrypt steps from
//! the same pre-commit state, committing one, and asserting the stale twin cannot
//! overwrite newer ratchet/replay/session state or expose plaintext twice.

mod common;
use common::e2ee_test_world::*;

use safe_e2ee_core::room_session::RoomInboundSession;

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
    trust_store: &TrustStore,
    room_id: &str,
) -> Result<(RoomOutboundSession, EncryptedRoomKeyForDevice)> {
    let expected_bob = ExpectedDeviceIdentity::new(BOB_USER_ID, BOB_DEVICE_ID);
    let room_outbound = RoomOutboundSession::new(room_id, ALICE_USER_ID, ALICE_DEVICE_ID);
    let room_key = room_outbound.room_key_payload();
    let context = RoomKeyShareContext::from_room_key_payload(
        &room_key,
        expected_bob,
        1,    // room_epoch attached to this share
        1,    // current_room_epoch trusted by Alice
        1,    // member/device epoch attached to this share
        1,    // current member/device epoch trusted by Alice
        true, // Bob is currently a room member
    );

    let mut transport = TestRoomKeyTransport::pq();
    let encrypted = world.e2ee.seal_room_key_for_room_epoch(
        trust_store,
        RoomKeySharingPolicy::RequireVerified,
        &mut transport,
        &room_key,
        expected_bob,
        &context,
    )?;

    Ok((room_outbound, encrypted.encrypted))
}

#[test]
fn same_one_to_one_ciphertext_exposes_plaintext_at_most_once() -> Result<()> {
    let mut world = AliceBobWorld::setup()?;

    let plaintext = b"P0 race: same 1:1 ciphertext must not expose plaintext twice";
    let (_envelope, olm) = world.alice_encrypt_to_bob(plaintext)?;

    expect_plaintext(world.bob_receive_from_alice(&olm)?, plaintext);

    // A racing duplicate delivery, retry, or replay of the exact same wire
    // event must fail closed at either Olm/session or E2EE replay layer.
    assert!(world.bob_receive_from_alice(&olm).is_err());

    Ok(())
}

#[test]
fn same_room_message_two_prepared_decrypt_steps_only_one_commit_exposes_plaintext() -> Result<()> {
    let mut outbound =
        RoomOutboundSession::new("!p0-room-race:example.org", ALICE_USER_ID, ALICE_DEVICE_ID);
    let room_key = outbound.room_key_payload();
    let mut inbound = RoomInboundSession::from_room_key_payload(room_key);

    let envelope = outbound.encrypt_next(b"P0 race: one room message")?;

    // Two workers prepare from the same pre-commit inbound session snapshot.
    // Plaintext remains private inside the prepared step until commit.
    let first_step = inbound.prepare_decrypt(&envelope)?;
    let second_step = inbound.prepare_decrypt(&envelope)?;

    let plaintext = first_step.commit(&mut inbound)?;
    assert_eq!(plaintext.as_slice(), b"P0 race: one room message");

    // The second worker is stale now. It must not overwrite the session state
    // or expose the same plaintext a second time.
    assert!(second_step.commit(&mut inbound).is_err());
    assert!(inbound.decrypt(&envelope).is_err());

    Ok(())
}

#[test]
fn two_prepared_room_outbound_encrypt_steps_only_one_can_commit() -> Result<()> {
    let mut outbound = RoomOutboundSession::new(
        "!p0-room-outbound-race:example.org",
        ALICE_USER_ID,
        ALICE_DEVICE_ID,
    );

    // Two send paths prepare from the same outbound state. Only one may advance
    // the chain key/message index. The stale one must not overwrite the newer
    // state or cause duplicate message_index/key reuse.
    let first_step = outbound.prepare_encrypt_next(b"first prepared send")?;
    let second_step = outbound.prepare_encrypt_next(b"stale prepared send")?;

    let first_envelope = first_step.commit(&mut outbound)?;
    assert_eq!(first_envelope.message_index, 0);

    assert!(second_step.commit(&mut outbound).is_err());

    let next_envelope = outbound.encrypt_next(b"next valid send after stale rejection")?;
    assert_eq!(next_envelope.message_index, 1);

    Ok(())
}

#[test]
fn same_room_key_event_two_open_attempts_only_first_installs_session() -> Result<()> {
    let world = AliceBobWorld::setup()?;
    let (_trust_owner, trust_store) =
        verified_bob_trust_store("p0-room-key-race-trust", &world.bob_bundle)?;
    let (_room_outbound, event) =
        seal_room_key_for_verified_bob(&world, &trust_store, "!p0-room-key-race:example.org")?;

    let replay_owner = TestOwner::new("p0-room-key-race-replay");
    let mut replay = ReplayProtectionState::load(replay_owner.as_str())?;

    let mut transport = TestRoomKeyTransport::pq();
    let _inbound = world.e2ee.open_room_key_from_device_replay_protected(
        &mut transport,
        &mut replay,
        &event,
        BOB_USER_ID,
        BOB_DEVICE_ID,
    )?;

    let mut transport = TestRoomKeyTransport::pq();
    assert!(world
        .e2ee
        .open_room_key_from_device_replay_protected(
            &mut transport,
            &mut replay,
            &event,
            BOB_USER_ID,
            BOB_DEVICE_ID,
        )
        .is_err());

    Ok(())
}
