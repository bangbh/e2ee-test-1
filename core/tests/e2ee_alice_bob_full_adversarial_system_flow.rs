#![cfg(feature = "mlkem-pqcrypto")]
#![allow(clippy::too_many_lines)]

//! Monolithic Alice/Bob adversarial E2EE flow.
//!
//! This test intentionally keeps many security cases in one long walkthrough so
//! a reviewer can read a single end-to-end story:
//!
//! 1. Alice/Bob establish a hybrid SafeMeet Olm-ML-KEM Session Binding + EC-PQ epoch ratchet session.
//! 2. Alice and Bob exchange real 1:1 ciphertext through the mock server.
//! 3. The server/attacker tries replay, out-of-order delivery, tamper,
//!    wrong-session rebinding, key substitution, TOFU replacement, downgrade,
//!    wrong recipient, room-key replay, room-message replay, room metadata
//!    rebinding, epoch mismatch, terminal trust states, and transaction/rollback
//!    guards.
//!
//! The narrower P0/P1 tests remain useful for pinpointing failures. This file is
//! a single integration "red team walkthrough" that combines the most important
//! invariants in one Alice/Bob flow.

mod common;
use common::e2ee_test_world::*;
use safe_e2ee_core::room_session::RoomInboundSession;

fn verified_trust_store_for_bob(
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

fn room_context_for(
    room_key: &RoomKeyPayload,
    recipient: ExpectedDeviceIdentity<'_>,
    room_epoch: u64,
    current_room_epoch: u64,
    member_epoch: u64,
    current_member_epoch: u64,
    is_member: bool,
) -> RoomKeyShareContext {
    RoomKeyShareContext::from_room_key_payload(
        room_key,
        recipient,
        room_epoch,
        current_room_epoch,
        member_epoch,
        current_member_epoch,
        is_member,
    )
}

fn assert_room_key_share_rejected(
    world: &AliceBobWorld,
    trust_store: &TrustStore,
    room_key: &RoomKeyPayload,
    expected_recipient: ExpectedDeviceIdentity<'_>,
    context: &RoomKeyShareContext,
) {
    let mut transport = TestRoomKeyTransport::pq();
    assert!(world
        .e2ee
        .seal_room_key_for_room_epoch(
            trust_store,
            RoomKeySharingPolicy::RequireVerified,
            &mut transport,
            room_key,
            expected_recipient,
            context,
        )
        .is_err());
}

fn assert_expected_once(observed_plaintexts: &[Vec<u8>], expected: &[u8]) {
    assert_observed_exactly_once(observed_plaintexts, expected);
}

#[test]
fn alice_bob_single_flow_covers_handshake_chat_room_and_adversarial_cases() -> Result<()> {
    // ---------------------------------------------------------------------
    // 0. Bootstrap: Alice/Bob create device keys, publish public bundles,
    //    claim PQ prekeys, create hybrid SafeMeet Olm-ML-KEM Session Binding, reject initial replay, and
    //    transactionally decrypt Alice's first EC-PQ epoch ratchet message.
    // ---------------------------------------------------------------------
    let mut world = AliceBobWorld::setup()?;

    // ---------------------------------------------------------------------
    // 1. Normal 1:1 message, ciphertext-only server relay, and replay reject.
    // ---------------------------------------------------------------------
    let alice_msg_1 =
        b"monolithic 1: Alice normal message after SafeMeet Olm-ML-KEM Session Binding";
    let (_env1, olm1) = world.alice_encrypt_to_bob(alice_msg_1)?;
    world.server.relay_olm_ciphertext(olm1.clone());
    let delivered1 = world.server.pop_olm_ciphertext()?;
    expect_plaintext(world.bob_receive_from_alice(&delivered1)?, alice_msg_1);

    // ATTACKER: exact replay of the same 1:1 ciphertext must fail at either
    // the Olm/session layer or the E2EE replay/ratchet layer.
    assert!(world.bob_receive_from_alice(&delivered1).is_err());

    // ---------------------------------------------------------------------
    // 2. Bob replies. This verifies the established hybrid session works in
    //    both directions, not only Alice -> Bob.
    // ---------------------------------------------------------------------
    let bob_reply = b"monolithic 2: Bob reply through same hybrid session";
    let (_reply_env, bob_olm) = world.bob_encrypt_to_alice(bob_reply)?;
    world.server.relay_olm_ciphertext(bob_olm.clone());
    let delivered_reply = world.server.pop_olm_ciphertext()?;
    expect_plaintext(world.alice_receive_from_bob(&delivered_reply)?, bob_reply);

    // ---------------------------------------------------------------------
    // 3. Out-of-order 1:1 delivery. Server delivers 4, 3, 2. The E2EE core may
    //    decrypt immediately or buffer, but every exposed plaintext must be
    //    authenticated and observed exactly once.
    // ---------------------------------------------------------------------
    let alice_msg_2 = b"monolithic 3: async message 2, delivered last";
    let alice_msg_3 = b"monolithic 4: async message 3, delivered second";
    let alice_msg_4 = b"monolithic 5: async message 4, delivered first";

    let (_env2, olm2) = world.alice_encrypt_to_bob(alice_msg_2)?;
    let (_env3, olm3) = world.alice_encrypt_to_bob(alice_msg_3)?;
    let (_env4, olm4) = world.alice_encrypt_to_bob(alice_msg_4)?;

    let allowed_async_plaintexts: &[&[u8]] = &[alice_msg_2, alice_msg_3, alice_msg_4];
    let mut observed_async_plaintexts = Vec::new();

    let msg4_buffered = record_async_plaintext_or_buffered(
        world.bob_receive_from_alice(&olm4)?,
        allowed_async_plaintexts,
        &mut observed_async_plaintexts,
    );
    let msg3_buffered = record_async_plaintext_or_buffered(
        world.bob_receive_from_alice(&olm3)?,
        allowed_async_plaintexts,
        &mut observed_async_plaintexts,
    );
    let msg2_buffered = record_async_plaintext_or_buffered(
        world.bob_receive_from_alice(&olm2)?,
        allowed_async_plaintexts,
        &mut observed_async_plaintexts,
    );

    if msg4_buffered || msg3_buffered || msg2_buffered {
        let mut pending_tx = InMemoryE2eeStateTransaction::new();
        let pending = world.e2ee.try_decrypt_pending_transactional(
            &mut world.bob_triple,
            &mut world.bob_replay,
            &mut pending_tx,
            BOB_USER_ID,
            BOB_DEVICE_ID,
            ALICE_DEVICE_ID,
            &world.hybrid_session_id,
        )?;
        for plaintext in pending {
            assert!(
                allowed_async_plaintexts.contains(&plaintext.as_slice()),
                "unexpected pending plaintext: {:?}",
                String::from_utf8_lossy(&plaintext)
            );
            observed_async_plaintexts.push(plaintext);
        }
    }

    assert_expected_once(&observed_async_plaintexts, alice_msg_2);
    assert_expected_once(&observed_async_plaintexts, alice_msg_3);
    assert_expected_once(&observed_async_plaintexts, alice_msg_4);

    // ---------------------------------------------------------------------
    // 4. EC-PQ epoch-ratchet tamper and wrong hybrid-session rebinding must fail.
    // ---------------------------------------------------------------------
    let wrong_context_envelope = world
        .alice_triple
        .encrypt_next(&world.hybrid_session_id, b"wrong hybrid id target")?;
    let wrong_hybrid_session_id = format!("{}:attacker-rebound", world.hybrid_session_id);
    let mut wrong_context_tx = InMemoryE2eeStateTransaction::new();
    assert!(world
        .e2ee
        .decrypt_ec_pq_epoch_message_transactional(
            &mut world.bob_triple,
            &mut world.bob_replay,
            &mut wrong_context_tx,
            BOB_USER_ID,
            BOB_DEVICE_ID,
            ALICE_DEVICE_ID,
            &wrong_hybrid_session_id,
            &wrong_context_envelope,
        )
        .is_err());

    let mut tampered_sparse = world.alice_triple.encrypt_next(
        &world.hybrid_session_id,
        b"tamper EC-PQ epoch ratchet target",
    )?;
    let last = tampered_sparse
        .last_mut()
        .expect("canonical EC-PQ epoch ratchet frame should not be empty");
    *last ^= 0x01;
    let mut tamper_tx = InMemoryE2eeStateTransaction::new();
    assert!(world
        .e2ee
        .decrypt_ec_pq_epoch_message_transactional(
            &mut world.bob_triple,
            &mut world.bob_replay,
            &mut tamper_tx,
            BOB_USER_ID,
            BOB_DEVICE_ID,
            ALICE_DEVICE_ID,
            &world.hybrid_session_id,
            &tampered_sparse,
        )
        .is_err());

    // Parser hardening: malformed canonical inputs must be rejected, not panic.
    assert!(EcPqEpochEnvelope::from_canonical_frame_bytes(&[]).is_err());
    assert!(RoomMessageEnvelope::from_canonical_frame_bytes(&[]).is_err());

    // ---------------------------------------------------------------------
    // 5. Transaction failure must not expose plaintext.
    // ---------------------------------------------------------------------
    let mut commit_failure_world = AliceBobWorld::setup()?;
    let envelope_bytes = commit_failure_world.alice_triple.encrypt_next(
        &commit_failure_world.hybrid_session_id,
        b"commit failure target",
    )?;
    let mut failing_tx = InMemoryE2eeStateTransaction::new_failing_commit();
    assert!(commit_failure_world
        .e2ee
        .decrypt_ec_pq_epoch_message_transactional(
            &mut commit_failure_world.bob_triple,
            &mut commit_failure_world.bob_replay,
            &mut failing_tx,
            BOB_USER_ID,
            BOB_DEVICE_ID,
            ALICE_DEVICE_ID,
            &commit_failure_world.hybrid_session_id,
            &envelope_bytes,
        )
        .is_err());

    // Replay transaction guard: staged-but-uncommitted replay records must not
    // mutate durable replay state.
    let replay_guard_envelope = world
        .alice_triple
        .encrypt_next(&world.hybrid_session_id, b"uncommitted replay guard")?;
    let replay_guard = EcPqEpochEnvelope::from_canonical_frame_bytes(&replay_guard_envelope)?;
    let mut replay_state = ReplayProtectionState::load_from_path(
        "monolithic-uncommitted-replay",
        world._runtime.replay_path("monolithic-uncommitted-replay"),
    )?;
    {
        let mut tx = replay_state.begin_transaction();
        tx.stage_ec_pq_epoch_envelope(ALICE_DEVICE_ID, &world.hybrid_session_id, &replay_guard)?;
    }
    assert!(!replay_state.has_seen_ec_pq_epoch_envelope(
        ALICE_DEVICE_ID,
        &world.hybrid_session_id,
        &replay_guard,
    ));

    // ---------------------------------------------------------------------
    // 6. Room-key distribution: Alice only shares room key to verified Bob over
    //    PQ-protected transport and Bob can decrypt room messages.
    // ---------------------------------------------------------------------
    let (_trust_owner, trust_store) =
        verified_trust_store_for_bob("monolithic-room-trust", &world.bob_bundle)?;
    let expected_bob = ExpectedDeviceIdentity::new(BOB_USER_ID, BOB_DEVICE_ID);

    let mut room_outbound = RoomOutboundSession::new(
        "!monolithic-alice-bob-room:example.org",
        ALICE_USER_ID,
        ALICE_DEVICE_ID,
    );
    let room_key = room_outbound.room_key_payload();
    let valid_room_context = room_context_for(&room_key, expected_bob, 1, 1, 7, 7, true);

    let mut pq_transport = TestRoomKeyTransport::pq();
    let encrypted_room_key = world.e2ee.seal_room_key_for_room_epoch(
        &trust_store,
        RoomKeySharingPolicy::RequireVerified,
        &mut pq_transport,
        &room_key,
        expected_bob,
        &valid_room_context,
    )?;

    // SERVER: relay encrypted room-key event only.
    world
        .server
        .relay_room_key(encrypted_room_key.encrypted.clone());
    let encrypted_room_key_for_bob = world.server.pop_room_key()?;

    // Wrong recipients cannot open Bob's room key.
    for (user_id, device_id) in [
        (BOB_USER_ID, "BOB_LAPTOP"),
        ("@carol:example.org", BOB_DEVICE_ID),
        (MALLORY_USER_ID, MALLORY_DEVICE_ID),
    ] {
        let mut pq_transport = TestRoomKeyTransport::pq();
        assert!(world
            .e2ee
            .open_room_key_from_device(
                &mut pq_transport,
                &encrypted_room_key_for_bob,
                user_id,
                device_id,
            )
            .is_err());
    }

    // Replay-protected room-key open: first open succeeds, identical event fails.
    let mut room_key_replay = ReplayProtectionState::load_from_path(
        "monolithic-room-key-replay",
        world._runtime.replay_path("monolithic-room-key-replay"),
    )?;
    let mut pq_transport = TestRoomKeyTransport::pq();
    let mut bob_room_inbound = world.e2ee.open_room_key_from_device_replay_protected(
        &mut pq_transport,
        &mut room_key_replay,
        &encrypted_room_key_for_bob,
        BOB_USER_ID,
        BOB_DEVICE_ID,
    )?;
    let mut pq_transport = TestRoomKeyTransport::pq();
    assert!(world
        .e2ee
        .open_room_key_from_device_replay_protected(
            &mut pq_transport,
            &mut room_key_replay,
            &encrypted_room_key_for_bob,
            BOB_USER_ID,
            BOB_DEVICE_ID,
        )
        .is_err());

    // ---------------------------------------------------------------------
    // 7. Room messages: out-of-order/skipped keys, replay, tamper, and
    //    cross-room/cross-metadata rebinding.
    // ---------------------------------------------------------------------
    let room_msg_0 = room_outbound.encrypt_next(b"room message 0")?;
    let room_msg_1 = room_outbound.encrypt_next(b"room message 1")?;
    let room_msg_2 = room_outbound.encrypt_next(b"room message 2 delivered first")?;

    assert_eq!(
        bob_room_inbound.decrypt(&room_msg_2)?.as_slice(),
        b"room message 2 delivered first"
    );
    assert_eq!(
        bob_room_inbound.decrypt(&room_msg_0)?.as_slice(),
        b"room message 0"
    );
    assert_eq!(
        bob_room_inbound.decrypt(&room_msg_1)?.as_slice(),
        b"room message 1"
    );
    assert!(bob_room_inbound.decrypt(&room_msg_1).is_err());

    let mut tampered_room = room_outbound.encrypt_next(b"room tamper target")?;
    tampered_room.aead_ciphertext[0] ^= 0x55;
    assert!(bob_room_inbound.decrypt(&tampered_room).is_err());

    let other_room_key = RoomOutboundSession::new(
        "!monolithic-other-room:example.org",
        ALICE_USER_ID,
        ALICE_DEVICE_ID,
    )
    .room_key_payload();
    let mut other_room_inbound = RoomInboundSession::from_room_key_payload(other_room_key);
    assert!(other_room_inbound.decrypt(&room_msg_0).is_err());

    let mut metadata_outbound = RoomOutboundSession::new(
        "!monolithic-metadata-room:example.org",
        ALICE_USER_ID,
        ALICE_DEVICE_ID,
    );
    let metadata_key = metadata_outbound.room_key_payload();
    let metadata_message = metadata_outbound.encrypt_next(b"metadata-bound room message")?;

    let mut changed_room = RoomInboundSession::from_room_key_payload(metadata_key.clone());
    let mut rebound = metadata_message.clone();
    rebound.room_id = "!attacker-room:example.org".to_owned();
    assert!(changed_room.decrypt(&rebound).is_err());

    let mut changed_session = RoomInboundSession::from_room_key_payload(metadata_key.clone());
    let mut rebound = metadata_message.clone();
    rebound.session_id = "attacker-session".to_owned();
    assert!(changed_session.decrypt(&rebound).is_err());

    let mut changed_sender = RoomInboundSession::from_room_key_payload(metadata_key);
    let mut rebound = metadata_message;
    rebound.sender_device_id = MALLORY_DEVICE_ID.to_owned();
    assert!(changed_sender.decrypt(&rebound).is_err());

    let canonical_room_frame = room_outbound
        .encrypt_next(b"canonical room parser target")?
        .to_canonical_frame_bytes()?;
    assert!(RoomMessageEnvelope::from_canonical_frame_bytes(&canonical_room_frame[..4]).is_err());

    // ---------------------------------------------------------------------
    // 8. Room-key policy negatives: unverified, non-PQ, stale epochs,
    //    non-member, and terminal device states.
    // ---------------------------------------------------------------------
    let unverified_owner = TestOwner::new("monolithic-room-unverified");
    let mut unverified_store = TrustStore::load(unverified_owner.as_str())?;
    unverified_store.observe_unverified_expected_bundle(expected_bob, &world.bob_bundle)?;
    assert_room_key_share_rejected(
        &world,
        &unverified_store,
        &room_key,
        expected_bob,
        &valid_room_context,
    );

    let mut non_pq_transport = TestRoomKeyTransport::non_pq();
    assert!(world
        .e2ee
        .seal_room_key_for_room_epoch(
            &trust_store,
            RoomKeySharingPolicy::RequireVerified,
            &mut non_pq_transport,
            &room_key,
            expected_bob,
            &valid_room_context,
        )
        .is_err());

    let stale_room_context = room_context_for(&room_key, expected_bob, 1, 2, 7, 7, true);
    assert_room_key_share_rejected(
        &world,
        &trust_store,
        &room_key,
        expected_bob,
        &stale_room_context,
    );

    let stale_member_context = room_context_for(&room_key, expected_bob, 2, 2, 7, 8, true);
    assert_room_key_share_rejected(
        &world,
        &trust_store,
        &room_key,
        expected_bob,
        &stale_member_context,
    );

    let removed_member_context = room_context_for(&room_key, expected_bob, 2, 2, 8, 8, false);
    assert_room_key_share_rejected(
        &world,
        &trust_store,
        &room_key,
        expected_bob,
        &removed_member_context,
    );

    for state in [
        VerificationState::Blocked,
        VerificationState::Revoked,
        VerificationState::Removed,
    ] {
        let owner = TestOwner::new("monolithic-terminal-state");
        let mut terminal_store = TrustStore::load(owner.as_str())?;
        terminal_store.verify_or_pin_expected_bundle(expected_bob, &world.bob_bundle)?;
        terminal_store.mark_expected_device_verified(expected_bob)?;
        match state {
            VerificationState::Blocked => terminal_store.block_expected_device(expected_bob)?,
            VerificationState::Revoked => terminal_store.revoke_expected_device(expected_bob)?,
            VerificationState::Removed => terminal_store.remove_expected_device(expected_bob)?,
            _ => unreachable!("only terminal negative states are tested here"),
        }
        assert_room_key_share_rejected(
            &world,
            &terminal_store,
            &room_key,
            expected_bob,
            &valid_room_context,
        );
    }

    // ---------------------------------------------------------------------
    // 9. Multi-device and device rotation: trust is per-device, not per-user.
    // ---------------------------------------------------------------------
    let bob_laptop = create_device(BOB_USER_ID, "BOB_LAPTOP")?;
    let multi_owner = TestOwner::new("monolithic-multi-device");
    let mut multi_store = TrustStore::load(multi_owner.as_str())?;
    let expected_bob_phone = ExpectedDeviceIdentity::new(BOB_USER_ID, BOB_DEVICE_ID);
    let expected_bob_laptop = ExpectedDeviceIdentity::new(BOB_USER_ID, "BOB_LAPTOP");

    multi_store.verify_or_pin_expected_bundle(expected_bob_phone, &world.bob_bundle)?;
    multi_store.mark_expected_device_verified(expected_bob_phone)?;
    multi_store.observe_unverified_expected_bundle(expected_bob_laptop, &bob_laptop.bundle)?;

    let laptop_context = room_context_for(&room_key, expected_bob_laptop, 1, 1, 1, 1, true);
    assert_room_key_share_rejected(
        &world,
        &multi_store,
        &room_key,
        expected_bob_laptop,
        &laptop_context,
    );

    multi_store.mark_expected_device_verified(expected_bob_laptop)?;
    let mut pq_transport = TestRoomKeyTransport::pq();
    assert!(world
        .e2ee
        .seal_room_key_for_room_epoch(
            &multi_store,
            RoomKeySharingPolicy::RequireVerified,
            &mut pq_transport,
            &room_key,
            expected_bob_laptop,
            &laptop_context,
        )
        .is_ok());

    // Even after Bob laptop is verified, it cannot open an event addressed to
    // Bob phone.
    let mut pq_transport = TestRoomKeyTransport::pq();
    assert!(world
        .e2ee
        .open_room_key_from_device(
            &mut pq_transport,
            &encrypted_room_key_for_bob,
            BOB_USER_ID,
            "BOB_LAPTOP",
        )
        .is_err());

    // ---------------------------------------------------------------------
    // 10. Server key substitution, TOFU replacement, and PQ prekey downgrade.
    // ---------------------------------------------------------------------
    let e2ee = ProductionE2eeContext::new();
    let alice = create_device(ALICE_USER_ID, ALICE_DEVICE_ID)?;
    let bob = create_device(BOB_USER_ID, BOB_DEVICE_ID)?;
    let mallory = create_device(MALLORY_USER_ID, MALLORY_DEVICE_ID)?;

    assert!(e2ee
        .create_outbound_olm_mlkem_setup(
            "classical-olm-session",
            ExpectedDeviceIdentity::new(ALICE_USER_ID, ALICE_DEVICE_ID),
            &alice.bundle,
            ExpectedDeviceIdentity::new(BOB_USER_ID, BOB_DEVICE_ID),
            &mallory.bundle,
        )
        .is_err());

    let tofu_owner = TestOwner::new("monolithic-tofu-replacement");
    let mut tofu_store = TrustStore::load(tofu_owner.as_str())?;
    let bob_replacement = create_device(BOB_USER_ID, BOB_DEVICE_ID)?;
    tofu_store.observe_unverified_expected_bundle(expected_bob, &bob.bundle)?;
    assert!(tofu_store
        .observe_unverified_expected_bundle(expected_bob, &bob_replacement.bundle)
        .is_err());
    assert!(tofu_store
        .verify_or_pin_expected_bundle(expected_bob, &bob_replacement.bundle)
        .is_err());

    let mut prekey_server = MockCiphertextOnlyServer::new();
    prekey_server.publish_device_bundle(bob.bundle.clone());
    assert!(prekey_server
        .claim_pq_epoch_prekeys(BOB_USER_ID, BOB_DEVICE_ID, 1)
        .is_err());

    let (one_public_pq_prekey, _one_private_pq_prekey) =
        generate_pq_epoch_prekeys(BOB_PQ_PREKEY_START + 9_000, 1);
    prekey_server.upload_pq_epoch_prekeys(BOB_USER_ID, BOB_DEVICE_ID, one_public_pq_prekey);
    assert_eq!(
        prekey_server
            .claim_pq_epoch_prekeys(BOB_USER_ID, BOB_DEVICE_ID, 1)?
            .len(),
        1,
    );
    assert!(prekey_server
        .claim_pq_epoch_prekeys(BOB_USER_ID, BOB_DEVICE_ID, 1)
        .is_err());

    // ---------------------------------------------------------------------
    // 11. Room inbound/outbound stale transaction guards.
    // ---------------------------------------------------------------------
    let mut stale_room_outbound = RoomOutboundSession::new(
        "!monolithic-stale-room:example.org",
        ALICE_USER_ID,
        ALICE_DEVICE_ID,
    );
    let stale_room_key = stale_room_outbound.room_key_payload();
    let mut stale_inbound = RoomInboundSession::from_room_key_payload(stale_room_key);

    let stale_msg0 = stale_room_outbound.encrypt_next(b"stale inbound message 0")?;
    let stale_step = stale_inbound.prepare_decrypt(&stale_msg0)?;
    assert_eq!(
        stale_inbound.decrypt(&stale_msg0)?.as_slice(),
        b"stale inbound message 0"
    );
    assert!(stale_step.commit(&mut stale_inbound).is_err());

    let stale_encrypt_step = stale_room_outbound.prepare_encrypt_next(b"stale outbound pending")?;
    let committed_msg = stale_room_outbound.encrypt_next(b"committed outbound")?;
    assert_eq!(committed_msg.message_index, 1);
    assert!(stale_encrypt_step.commit(&mut stale_room_outbound).is_err());

    Ok(())
}
