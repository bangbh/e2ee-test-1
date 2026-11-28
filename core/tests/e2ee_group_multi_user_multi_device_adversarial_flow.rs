#![cfg(feature = "mlkem-pqcrypto")]

//! Full group E2EE adversarial flow for at least 3 users.
//!
//! Scope: E2EE core only. This test does not implement server membership, fan-out,
//! push, rate limiting, or Key Transparency backend. Instead, it simulates the
//! app/server layer by passing room/member epoch and membership booleans into the
//! E2EE core policy context, then verifies that the core fails closed.
//!
//! Actors:
//! - Alice phone: room sender.
//! - Bob phone + Bob laptop: existing member with multiple devices.
//! - Carol phone + Carol laptop: joins later, also multi-device.
//! - Mallory phone: attacker / wrong recipient.
//!
//! Covered risks:
//! - multi-user and multi-device room-key fan-out;
//! - verified device does not imply every device of same user is verified;
//! - wrong recipient cannot open another device's room key;
//! - non-member, stale room/member epoch, non-PQ transport are rejected;
//! - out-of-order room messages are safe;
//! - replayed/tampered/cross-room/cross-sender messages are rejected;
//! - new member cannot decrypt old history without an old key;
//! - removed member cannot receive/decrypt after session rotation;
//! - revoked device cannot receive future room keys;
//! - stale inbound/outbound room-session steps cannot overwrite newer state.

mod common;

use common::e2ee_test_world::*;
use safe_e2ee_core::device_bundle::ExpectedDeviceIdentity;
use safe_e2ee_core::room_session::{RoomInboundSession, RoomKeyPayload, RoomMessageEnvelope};

const ROOM_ID: &str = "!large-group-room:example.org";
const OTHER_ROOM_ID: &str = "!other-room:example.org";

const BOB_LAPTOP_DEVICE_ID: &str = "BOB_LAPTOP";
const CAROL_USER_ID: &str = "@carol:example.org";
const CAROL_PHONE_DEVICE_ID: &str = "CAROL_PHONE";
const CAROL_LAPTOP_DEVICE_ID: &str = "CAROL_LAPTOP";

fn expected<'a>(user_id: &'a str, device_id: &'a str) -> ExpectedDeviceIdentity<'a> {
    ExpectedDeviceIdentity::new(user_id, device_id)
}

#[allow(clippy::too_many_arguments)]
fn room_context(
    room_key: &RoomKeyPayload,
    recipient_user_id: &str,
    recipient_device_id: &str,
    room_epoch: u64,
    current_room_epoch: u64,
    member_epoch: u64,
    current_member_epoch: u64,
    recipient_is_member: bool,
) -> RoomKeyShareContext {
    RoomKeyShareContext::from_room_key_payload(
        room_key,
        expected(recipient_user_id, recipient_device_id),
        room_epoch,
        current_room_epoch,
        member_epoch,
        current_member_epoch,
        recipient_is_member,
    )
}

fn seal_room_key_to_device(
    e2ee: ProductionE2eeContext,
    trust_store: &TrustStore,
    room_key: &RoomKeyPayload,
    recipient_user_id: &str,
    recipient_device_id: &str,
    context: &RoomKeyShareContext,
) -> Result<safe_e2ee_core::room_group_policy::EpochBoundEncryptedRoomKeyForDevice> {
    let mut transport = TestRoomKeyTransport::pq();
    e2ee.seal_room_key_for_room_epoch(
        trust_store,
        RoomKeySharingPolicy::RequireVerified,
        &mut transport,
        room_key,
        expected(recipient_user_id, recipient_device_id),
        context,
    )
}

fn open_room_key_for_device(
    e2ee: ProductionE2eeContext,
    encrypted: &EncryptedRoomKeyForDevice,
    recipient_user_id: &str,
    recipient_device_id: &str,
) -> Result<RoomInboundSession> {
    let mut transport = TestRoomKeyTransport::pq();
    e2ee.open_room_key_from_device(
        &mut transport,
        encrypted,
        recipient_user_id,
        recipient_device_id,
    )
}

fn assert_decrypts(
    session: &mut RoomInboundSession,
    envelope: &RoomMessageEnvelope,
    expected_plaintext: &[u8],
) -> Result<()> {
    assert_eq!(session.decrypt(envelope)?.as_slice(), expected_plaintext);
    Ok(())
}

fn assert_wrong_recipient_rejected(
    e2ee: ProductionE2eeContext,
    encrypted: &EncryptedRoomKeyForDevice,
) {
    assert!(open_room_key_for_device(e2ee, encrypted, BOB_USER_ID, BOB_LAPTOP_DEVICE_ID).is_err());
    assert!(
        open_room_key_for_device(e2ee, encrypted, CAROL_USER_ID, CAROL_PHONE_DEVICE_ID).is_err()
    );
    assert!(open_room_key_for_device(e2ee, encrypted, MALLORY_USER_ID, MALLORY_DEVICE_ID).is_err());
}

#[test]
fn group_three_users_multi_device_adversarial_room_flow() -> Result<()> {
    let e2ee = ProductionE2eeContext::new();

    // ---------------------------------------------------------------------
    // CLIENT DEVICES: local device material. Server/app may route public
    // bundles, but private keys and room keys stay client-side.
    // ---------------------------------------------------------------------
    let bob_phone = create_device(BOB_USER_ID, BOB_DEVICE_ID)?;
    let bob_laptop = create_device(BOB_USER_ID, BOB_LAPTOP_DEVICE_ID)?;
    let carol_phone = create_device(CAROL_USER_ID, CAROL_PHONE_DEVICE_ID)?;
    let carol_laptop = create_device(CAROL_USER_ID, CAROL_LAPTOP_DEVICE_ID)?;
    let mallory_phone = create_device(MALLORY_USER_ID, MALLORY_DEVICE_ID)?;

    let owner = TestOwner::new("group-three-users-multi-device-flow");
    let mut trust_store = TrustStore::load(owner.as_str())?;

    // Bob phone starts verified. Bob laptop is observed but not verified yet.
    trust_store
        .verify_or_pin_expected_bundle(expected(BOB_USER_ID, BOB_DEVICE_ID), &bob_phone.bundle)?;
    trust_store.mark_expected_device_verified(expected(BOB_USER_ID, BOB_DEVICE_ID))?;
    trust_store.observe_unverified_expected_bundle(
        expected(BOB_USER_ID, BOB_LAPTOP_DEVICE_ID),
        &bob_laptop.bundle,
    )?;

    // Carol devices are known and can be verified, but Carol is not a member in
    // epoch 1. This checks that device trust alone is insufficient.
    trust_store.verify_or_pin_expected_bundle(
        expected(CAROL_USER_ID, CAROL_PHONE_DEVICE_ID),
        &carol_phone.bundle,
    )?;
    trust_store.mark_expected_device_verified(expected(CAROL_USER_ID, CAROL_PHONE_DEVICE_ID))?;
    trust_store.verify_or_pin_expected_bundle(
        expected(CAROL_USER_ID, CAROL_LAPTOP_DEVICE_ID),
        &carol_laptop.bundle,
    )?;
    trust_store.mark_expected_device_verified(expected(CAROL_USER_ID, CAROL_LAPTOP_DEVICE_ID))?;

    // Mallory has a valid self-consistent bundle, but not a trusted recipient in
    // this room flow.
    trust_store.observe_unverified_expected_bundle(
        expected(MALLORY_USER_ID, MALLORY_DEVICE_ID),
        &mallory_phone.bundle,
    )?;

    // ---------------------------------------------------------------------
    // EPOCH 1: room contains Alice + Bob. Carol is not a member yet.
    // ---------------------------------------------------------------------
    let room_epoch_1 = 1;
    let member_epoch_1 = 10;
    let mut alice_room_v1 = RoomOutboundSession::new(ROOM_ID, ALICE_USER_ID, ALICE_DEVICE_ID);
    let room_key_v1 = alice_room_v1.room_key_payload();

    let bob_phone_ctx_v1 = room_context(
        &room_key_v1,
        BOB_USER_ID,
        BOB_DEVICE_ID,
        room_epoch_1,
        room_epoch_1,
        member_epoch_1,
        member_epoch_1,
        true,
    );
    let bob_phone_key_v1 = seal_room_key_to_device(
        e2ee,
        &trust_store,
        &room_key_v1,
        BOB_USER_ID,
        BOB_DEVICE_ID,
        &bob_phone_ctx_v1,
    )?;
    assert_eq!(bob_phone_key_v1.room_epoch, room_epoch_1);
    assert_eq!(bob_phone_key_v1.member_epoch, member_epoch_1);

    let mut bob_phone_inbound_v1 = open_room_key_for_device(
        e2ee,
        &bob_phone_key_v1.encrypted,
        BOB_USER_ID,
        BOB_DEVICE_ID,
    )?;

    // Same user's unverified laptop must not inherit Bob phone's trust.
    let bob_laptop_ctx_v1 = room_context(
        &room_key_v1,
        BOB_USER_ID,
        BOB_LAPTOP_DEVICE_ID,
        room_epoch_1,
        room_epoch_1,
        member_epoch_1,
        member_epoch_1,
        true,
    );
    assert!(seal_room_key_to_device(
        e2ee,
        &trust_store,
        &room_key_v1,
        BOB_USER_ID,
        BOB_LAPTOP_DEVICE_ID,
        &bob_laptop_ctx_v1,
    )
    .is_err());

    trust_store.mark_expected_device_verified(expected(BOB_USER_ID, BOB_LAPTOP_DEVICE_ID))?;
    let bob_laptop_key_v1 = seal_room_key_to_device(
        e2ee,
        &trust_store,
        &room_key_v1,
        BOB_USER_ID,
        BOB_LAPTOP_DEVICE_ID,
        &bob_laptop_ctx_v1,
    )?;
    let mut bob_laptop_inbound_v1 = open_room_key_for_device(
        e2ee,
        &bob_laptop_key_v1.encrypted,
        BOB_USER_ID,
        BOB_LAPTOP_DEVICE_ID,
    )?;

    // The encrypted key for Bob phone is bound to Bob phone only.
    assert_wrong_recipient_rejected(e2ee, &bob_phone_key_v1.encrypted);

    // Carol is verified but not a member in epoch 1, so she cannot receive the
    // epoch-1 room key and therefore cannot read epoch-1 history.
    let carol_phone_non_member_ctx_v1 = room_context(
        &room_key_v1,
        CAROL_USER_ID,
        CAROL_PHONE_DEVICE_ID,
        room_epoch_1,
        room_epoch_1,
        member_epoch_1,
        member_epoch_1,
        false,
    );
    assert!(seal_room_key_to_device(
        e2ee,
        &trust_store,
        &room_key_v1,
        CAROL_USER_ID,
        CAROL_PHONE_DEVICE_ID,
        &carol_phone_non_member_ctx_v1,
    )
    .is_err());

    // Stale epochs and non-PQ transport are fail-closed.
    let stale_room_ctx = room_context(
        &room_key_v1,
        BOB_USER_ID,
        BOB_DEVICE_ID,
        room_epoch_1,
        room_epoch_1 + 1,
        member_epoch_1,
        member_epoch_1,
        true,
    );
    assert!(seal_room_key_to_device(
        e2ee,
        &trust_store,
        &room_key_v1,
        BOB_USER_ID,
        BOB_DEVICE_ID,
        &stale_room_ctx,
    )
    .is_err());

    let stale_member_ctx = room_context(
        &room_key_v1,
        BOB_USER_ID,
        BOB_DEVICE_ID,
        room_epoch_1,
        room_epoch_1,
        member_epoch_1,
        member_epoch_1 + 1,
        true,
    );
    assert!(seal_room_key_to_device(
        e2ee,
        &trust_store,
        &room_key_v1,
        BOB_USER_ID,
        BOB_DEVICE_ID,
        &stale_member_ctx,
    )
    .is_err());

    let mut non_pq_transport = TestRoomKeyTransport::non_pq();
    assert!(e2ee
        .seal_room_key_for_room_epoch(
            &trust_store,
            RoomKeySharingPolicy::RequireVerified,
            &mut non_pq_transport,
            &room_key_v1,
            expected(BOB_USER_ID, BOB_DEVICE_ID),
            &bob_phone_ctx_v1,
        )
        .is_err());

    // ---------------------------------------------------------------------
    // Epoch-1 room messages: out-of-order delivery, replay, tamper, cross-room
    // and wrong metadata attacks.
    // ---------------------------------------------------------------------
    let msg0 = alice_room_v1.encrypt_next(b"epoch1 message 0")?;
    let msg1 = alice_room_v1.encrypt_next(b"epoch1 message 1")?;
    let msg2 = alice_room_v1.encrypt_next(b"epoch1 message 2 delivered first")?;

    // Out-of-order delivery to Bob phone: message 2 arrives before 0 and 1.
    assert_decrypts(
        &mut bob_phone_inbound_v1,
        &msg2,
        b"epoch1 message 2 delivered first",
    )?;
    assert_decrypts(&mut bob_phone_inbound_v1, &msg0, b"epoch1 message 0")?;
    assert_decrypts(&mut bob_phone_inbound_v1, &msg1, b"epoch1 message 1")?;

    // Bob laptop receives in order to prove multiple verified devices can read
    // the same session after separate room-key delivery.
    assert_decrypts(&mut bob_laptop_inbound_v1, &msg0, b"epoch1 message 0")?;
    assert_decrypts(&mut bob_laptop_inbound_v1, &msg1, b"epoch1 message 1")?;
    assert_decrypts(
        &mut bob_laptop_inbound_v1,
        &msg2,
        b"epoch1 message 2 delivered first",
    )?;

    // Replay of an already seen room message index is rejected.
    assert!(bob_laptop_inbound_v1.decrypt(&msg1).is_err());

    // Tamper with ciphertext: AEAD must reject.
    let mut tampered = alice_room_v1.encrypt_next(b"epoch1 tamper target")?;
    tampered.aead_ciphertext[0] ^= 0x55;
    assert!(bob_laptop_inbound_v1.decrypt(&tampered).is_err());

    // Cross-room replay / metadata rebinding: the same ciphertext cannot be
    // accepted under another room/session/sender/index context.
    let mut wrong_room = msg2.clone();
    wrong_room.room_id = OTHER_ROOM_ID.to_owned();
    assert!(bob_laptop_inbound_v1.decrypt(&wrong_room).is_err());

    let mut wrong_sender = msg2.clone();
    wrong_sender.sender_device_id = MALLORY_DEVICE_ID.to_owned();
    assert!(bob_laptop_inbound_v1.decrypt(&wrong_sender).is_err());

    let mut far_future = msg2.clone();
    far_future.message_index = 1_000_000;
    assert!(bob_laptop_inbound_v1.decrypt(&far_future).is_err());

    // Stale transaction guards for room-session state.
    let mut stale_inbound = RoomInboundSession::from_room_key_payload(room_key_v1.clone());
    let stale_step = stale_inbound.prepare_decrypt(&msg0)?;
    assert_decrypts(&mut stale_inbound, &msg1, b"epoch1 message 1")?;
    assert!(stale_step.commit(&mut stale_inbound).is_err());

    let mut stale_outbound = RoomOutboundSession::new(ROOM_ID, ALICE_USER_ID, ALICE_DEVICE_ID);
    let stale_encrypt_step = stale_outbound.prepare_encrypt_next(b"stale outbound step")?;
    let _newer_message = stale_outbound.encrypt_next(b"newer outbound message")?;
    assert!(stale_encrypt_step.commit(&mut stale_outbound).is_err());

    // ---------------------------------------------------------------------
    // EPOCH 2: Carol joins. Alice rotates room session. Carol receives only the
    // new session and cannot decrypt epoch-1 history with epoch-2 state.
    // ---------------------------------------------------------------------
    let room_epoch_2 = 2;
    let member_epoch_2 = 20;
    let mut alice_room_v2 = RoomOutboundSession::new(ROOM_ID, ALICE_USER_ID, ALICE_DEVICE_ID);
    let room_key_v2 = alice_room_v2.room_key_payload();

    let bob_phone_ctx_v2 = room_context(
        &room_key_v2,
        BOB_USER_ID,
        BOB_DEVICE_ID,
        room_epoch_2,
        room_epoch_2,
        member_epoch_2,
        member_epoch_2,
        true,
    );
    let carol_phone_ctx_v2 = room_context(
        &room_key_v2,
        CAROL_USER_ID,
        CAROL_PHONE_DEVICE_ID,
        room_epoch_2,
        room_epoch_2,
        member_epoch_2,
        member_epoch_2,
        true,
    );
    let carol_laptop_ctx_v2 = room_context(
        &room_key_v2,
        CAROL_USER_ID,
        CAROL_LAPTOP_DEVICE_ID,
        room_epoch_2,
        room_epoch_2,
        member_epoch_2,
        member_epoch_2,
        true,
    );

    let bob_phone_key_v2 = seal_room_key_to_device(
        e2ee,
        &trust_store,
        &room_key_v2,
        BOB_USER_ID,
        BOB_DEVICE_ID,
        &bob_phone_ctx_v2,
    )?;
    let carol_phone_key_v2 = seal_room_key_to_device(
        e2ee,
        &trust_store,
        &room_key_v2,
        CAROL_USER_ID,
        CAROL_PHONE_DEVICE_ID,
        &carol_phone_ctx_v2,
    )?;
    let carol_laptop_key_v2 = seal_room_key_to_device(
        e2ee,
        &trust_store,
        &room_key_v2,
        CAROL_USER_ID,
        CAROL_LAPTOP_DEVICE_ID,
        &carol_laptop_ctx_v2,
    )?;

    let mut bob_phone_inbound_v2 = open_room_key_for_device(
        e2ee,
        &bob_phone_key_v2.encrypted,
        BOB_USER_ID,
        BOB_DEVICE_ID,
    )?;
    let mut carol_phone_inbound_v2 = open_room_key_for_device(
        e2ee,
        &carol_phone_key_v2.encrypted,
        CAROL_USER_ID,
        CAROL_PHONE_DEVICE_ID,
    )?;
    let mut carol_laptop_inbound_v2 = open_room_key_for_device(
        e2ee,
        &carol_laptop_key_v2.encrypted,
        CAROL_USER_ID,
        CAROL_LAPTOP_DEVICE_ID,
    )?;

    // Carol's epoch-2 session must not decrypt epoch-1 history.
    assert!(carol_phone_inbound_v2.decrypt(&msg0).is_err());

    let v2_msg0 = alice_room_v2.encrypt_next(b"epoch2 welcome Carol")?;
    let v2_msg1 = alice_room_v2.encrypt_next(b"epoch2 group message")?;

    assert_decrypts(&mut bob_phone_inbound_v2, &v2_msg0, b"epoch2 welcome Carol")?;
    assert_decrypts(
        &mut carol_phone_inbound_v2,
        &v2_msg1,
        b"epoch2 group message",
    )?;
    assert_decrypts(
        &mut carol_laptop_inbound_v2,
        &v2_msg0,
        b"epoch2 welcome Carol",
    )?;

    // ---------------------------------------------------------------------
    // EPOCH 3: Bob is removed. Alice rotates again. Bob's old inbound state
    // cannot decrypt the new session, and core refuses to share the new key to
    // Bob when caller marks him as not a member.
    // ---------------------------------------------------------------------
    let room_epoch_3 = 3;
    let member_epoch_3 = 30;
    let mut alice_room_v3 = RoomOutboundSession::new(ROOM_ID, ALICE_USER_ID, ALICE_DEVICE_ID);
    let room_key_v3 = alice_room_v3.room_key_payload();

    let bob_removed_ctx_v3 = room_context(
        &room_key_v3,
        BOB_USER_ID,
        BOB_DEVICE_ID,
        room_epoch_3,
        room_epoch_3,
        member_epoch_3,
        member_epoch_3,
        false,
    );
    assert!(seal_room_key_to_device(
        e2ee,
        &trust_store,
        &room_key_v3,
        BOB_USER_ID,
        BOB_DEVICE_ID,
        &bob_removed_ctx_v3,
    )
    .is_err());

    let carol_phone_ctx_v3 = room_context(
        &room_key_v3,
        CAROL_USER_ID,
        CAROL_PHONE_DEVICE_ID,
        room_epoch_3,
        room_epoch_3,
        member_epoch_3,
        member_epoch_3,
        true,
    );
    let carol_key_v3 = seal_room_key_to_device(
        e2ee,
        &trust_store,
        &room_key_v3,
        CAROL_USER_ID,
        CAROL_PHONE_DEVICE_ID,
        &carol_phone_ctx_v3,
    )?;
    let mut carol_phone_inbound_v3 = open_room_key_for_device(
        e2ee,
        &carol_key_v3.encrypted,
        CAROL_USER_ID,
        CAROL_PHONE_DEVICE_ID,
    )?;

    let v3_msg0 = alice_room_v3.encrypt_next(b"epoch3 after Bob removed")?;
    assert!(bob_phone_inbound_v2.decrypt(&v3_msg0).is_err());
    assert_decrypts(
        &mut carol_phone_inbound_v3,
        &v3_msg0,
        b"epoch3 after Bob removed",
    )?;

    // ---------------------------------------------------------------------
    // EPOCH 4: Carol laptop is revoked. Alice rotates and shares only to Carol
    // phone. The revoked laptop cannot receive future keys.
    // ---------------------------------------------------------------------
    trust_store.revoke_expected_device(expected(CAROL_USER_ID, CAROL_LAPTOP_DEVICE_ID))?;

    let room_epoch_4 = 4;
    let member_epoch_4 = 40;
    let alice_room_v4 = RoomOutboundSession::new(ROOM_ID, ALICE_USER_ID, ALICE_DEVICE_ID);
    let room_key_v4 = alice_room_v4.room_key_payload();

    let carol_phone_ctx_v4 = room_context(
        &room_key_v4,
        CAROL_USER_ID,
        CAROL_PHONE_DEVICE_ID,
        room_epoch_4,
        room_epoch_4,
        member_epoch_4,
        member_epoch_4,
        true,
    );
    let carol_laptop_ctx_v4 = room_context(
        &room_key_v4,
        CAROL_USER_ID,
        CAROL_LAPTOP_DEVICE_ID,
        room_epoch_4,
        room_epoch_4,
        member_epoch_4,
        member_epoch_4,
        true,
    );

    assert!(seal_room_key_to_device(
        e2ee,
        &trust_store,
        &room_key_v4,
        CAROL_USER_ID,
        CAROL_PHONE_DEVICE_ID,
        &carol_phone_ctx_v4,
    )
    .is_ok());
    assert!(seal_room_key_to_device(
        e2ee,
        &trust_store,
        &room_key_v4,
        CAROL_USER_ID,
        CAROL_LAPTOP_DEVICE_ID,
        &carol_laptop_ctx_v4,
    )
    .is_err());

    // Terminal device states are fail-closed, even for a previously valid
    // bundle. Use fresh stores so each terminal state is independent.
    for state in [
        VerificationState::Blocked,
        VerificationState::Revoked,
        VerificationState::Removed,
    ] {
        let owner = TestOwner::new("group-terminal-device-state");
        let mut store = TrustStore::load(owner.as_str())?;
        store.verify_or_pin_expected_bundle(
            expected(BOB_USER_ID, BOB_DEVICE_ID),
            &bob_phone.bundle,
        )?;
        store.mark_expected_device_verified(expected(BOB_USER_ID, BOB_DEVICE_ID))?;

        match state {
            VerificationState::Blocked => {
                store.block_expected_device(expected(BOB_USER_ID, BOB_DEVICE_ID))?
            }
            VerificationState::Revoked => {
                store.revoke_expected_device(expected(BOB_USER_ID, BOB_DEVICE_ID))?
            }
            VerificationState::Removed => {
                store.remove_expected_device(expected(BOB_USER_ID, BOB_DEVICE_ID))?
            }
            _ => unreachable!("only terminal negative states are tested"),
        }

        assert!(seal_room_key_to_device(
            e2ee,
            &store,
            &room_key_v1,
            BOB_USER_ID,
            BOB_DEVICE_ID,
            &bob_phone_ctx_v1,
        )
        .is_err());
    }

    Ok(())
}
