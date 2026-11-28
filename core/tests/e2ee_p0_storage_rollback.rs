#![cfg(feature = "mlkem-pqcrypto")]

mod common;
use common::e2ee_test_world::*;
use safe_e2ee_core::room_session::RoomInboundSession;
use std::fs;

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

fn encrypted_room_key_for_verified_bob(
    world: &AliceBobWorld,
    owner_prefix: &str,
    room_id: &str,
) -> Result<EncryptedRoomKeyForDevice> {
    let (_owner, trust_store) = verified_bob_trust_store(owner_prefix, &world.bob_bundle)?;
    let expected_bob = ExpectedDeviceIdentity::new(BOB_USER_ID, BOB_DEVICE_ID);

    let room_outbound = RoomOutboundSession::new(room_id, ALICE_USER_ID, ALICE_DEVICE_ID);
    let room_key = room_outbound.room_key_payload();
    let context =
        RoomKeyShareContext::from_room_key_payload(&room_key, expected_bob, 1, 1, 1, 1, true);

    let mut pq_transport = TestRoomKeyTransport::pq();
    let encrypted = world.e2ee.seal_room_key_for_room_epoch(
        &trust_store,
        RoomKeySharingPolicy::RequireVerified,
        &mut pq_transport,
        &room_key,
        expected_bob,
        &context,
    )?;

    Ok(encrypted.encrypted)
}

#[test]
fn uncommitted_replay_transaction_does_not_mutate_replay_state() -> Result<()> {
    let mut world = AliceBobWorld::setup()?;

    let envelope_bytes = world
        .alice_triple
        .encrypt_next(&world.hybrid_session_id, b"rollback transaction target")?;
    let envelope = EcPqEpochEnvelope::from_canonical_frame_bytes(&envelope_bytes)?;

    let replay_path = world._runtime.replay_path("p0-storage-rollback-replay-tx");
    let mut replay =
        ReplayProtectionState::load_from_path("p0-storage-rollback-replay-tx", replay_path)?;

    {
        let mut tx = replay.begin_transaction();
        tx.stage_ec_pq_epoch_envelope(ALICE_DEVICE_ID, &world.hybrid_session_id, &envelope)?;
        // SECURITY INVARIANT:
        // Dropping an uncommitted transaction must not record replay state.
        // Otherwise a failed decrypt path could permanently block a valid
        // message without having authenticated or exposed plaintext.
    }

    assert!(!replay.has_seen_ec_pq_epoch_envelope(
        ALICE_DEVICE_ID,
        &world.hybrid_session_id,
        &envelope,
    ));

    {
        let mut tx = replay.begin_transaction();
        tx.stage_ec_pq_epoch_envelope(ALICE_DEVICE_ID, &world.hybrid_session_id, &envelope)?;
        tx.commit()?;
    }

    assert!(replay.has_seen_ec_pq_epoch_envelope(
        ALICE_DEVICE_ID,
        &world.hybrid_session_id,
        &envelope,
    ));

    Ok(())
}

#[test]
fn stale_room_inbound_decrypt_step_cannot_overwrite_newer_session_state() -> Result<()> {
    let mut room_outbound = RoomOutboundSession::new(
        "!p0-storage-rollback-inbound-stale:example.org",
        ALICE_USER_ID,
        ALICE_DEVICE_ID,
    );
    let room_key = room_outbound.room_key_payload();
    let mut inbound = RoomInboundSession::from_room_key_payload(room_key);

    let msg0 = room_outbound.encrypt_next(b"room message 0")?;

    // Prepare a decrypt step but do not commit it yet. This simulates an app
    // that authenticated plaintext and staged a future room-session state, but
    // has not durably persisted that state yet.
    let stale_step = inbound.prepare_decrypt(&msg0)?;

    // Another path advances the same inbound session first.
    assert_eq!(inbound.decrypt(&msg0)?.as_slice(), b"room message 0");

    // The stale step must not be allowed to roll the session back or overwrite
    // the already-advanced replay/message-index state.
    assert!(stale_step.commit(&mut inbound).is_err());

    Ok(())
}

#[test]
fn stale_room_outbound_encrypt_step_cannot_overwrite_newer_session_state() -> Result<()> {
    let mut room_outbound = RoomOutboundSession::new(
        "!p0-storage-rollback-outbound-stale:example.org",
        ALICE_USER_ID,
        ALICE_DEVICE_ID,
    );

    // Prepare an outbound step from index 0 but do not commit it.
    let stale_step = room_outbound.prepare_encrypt_next(b"stale pending message")?;

    // A newer encryption commits first and advances the outbound chain.
    let committed = room_outbound.encrypt_next(b"committed message")?;
    assert_eq!(committed.message_index, 0);

    // The older prepared step must not overwrite the newer outbound chain key
    // or reuse message index 0.
    assert!(stale_step.commit(&mut room_outbound).is_err());

    Ok(())
}

#[test]
fn replay_protected_room_key_event_rejects_same_event_without_rollback() -> Result<()> {
    let world = AliceBobWorld::setup()?;
    let encrypted = encrypted_room_key_for_verified_bob(
        &world,
        "p0-storage-rollback-room-key-no-rollback",
        "!p0-storage-rollback-room-key-no-rollback:example.org",
    )?;

    let replay_path = world._runtime.replay_path("p0-storage-room-key-replay");
    let mut replay =
        ReplayProtectionState::load_from_path("p0-storage-room-key-replay", replay_path)?;

    let mut pq_transport = TestRoomKeyTransport::pq();
    let _inbound = world.e2ee.open_room_key_from_device_replay_protected(
        &mut pq_transport,
        &mut replay,
        &encrypted,
        BOB_USER_ID,
        BOB_DEVICE_ID,
    )?;

    assert!(replay.has_seen_room_key_event(&encrypted));

    let mut pq_transport = TestRoomKeyTransport::pq();
    assert!(world
        .e2ee
        .open_room_key_from_device_replay_protected(
            &mut pq_transport,
            &mut replay,
            &encrypted,
            BOB_USER_ID,
            BOB_DEVICE_ID,
        )
        .is_err());

    Ok(())
}

#[test]
#[ignore = "security target: requires production anti-rollback storage/monotonic marker"]
fn replay_log_rollback_must_not_allow_room_key_event_reinstall_security_target() -> Result<()> {
    let world = AliceBobWorld::setup()?;
    let encrypted = encrypted_room_key_for_verified_bob(
        &world,
        "p0-storage-rollback-room-key-target",
        "!p0-storage-rollback-room-key-target:example.org",
    )?;

    let replay_path = world
        ._runtime
        .replay_path("p0-storage-room-key-rollback-target");
    let snapshot_path = world
        ._runtime
        .replay_path("p0-storage-room-key-rollback-target.snapshot");

    let _ = fs::remove_file(&replay_path);
    let _ = fs::remove_file(&snapshot_path);
    fs::write(&snapshot_path, b"")?;

    let mut replay = ReplayProtectionState::load_from_path(
        "p0-storage-room-key-rollback-target",
        replay_path.clone(),
    )?;

    let mut pq_transport = TestRoomKeyTransport::pq();
    let _inbound = world.e2ee.open_room_key_from_device_replay_protected(
        &mut pq_transport,
        &mut replay,
        &encrypted,
        BOB_USER_ID,
        BOB_DEVICE_ID,
    )?;

    assert!(replay.has_seen_room_key_event(&encrypted));

    // ATTACKER/STORAGE: roll the durable replay log back to the pre-open
    // snapshot. A production backend must detect this with a monotonic marker,
    // secure storage generation, transparency log, or equivalent system guard.
    fs::copy(&snapshot_path, &replay_path)?;

    let mut rolled_back_replay =
        ReplayProtectionState::load_from_path("p0-storage-room-key-rollback-target", replay_path)?;

    let mut pq_transport = TestRoomKeyTransport::pq();
    assert!(world
        .e2ee
        .open_room_key_from_device_replay_protected(
            &mut pq_transport,
            &mut rolled_back_replay,
            &encrypted,
            BOB_USER_ID,
            BOB_DEVICE_ID,
        )
        .is_err());

    Ok(())
}

#[test]
#[ignore = "security target: requires production anti-rollback storage/monotonic marker"]
fn room_inbound_session_rollback_must_not_redecrypt_old_message_security_target() -> Result<()> {
    let mut room_outbound = RoomOutboundSession::new(
        "!p0-storage-rollback-room-session-target:example.org",
        ALICE_USER_ID,
        ALICE_DEVICE_ID,
    );
    let room_key = room_outbound.room_key_payload();
    let mut inbound = RoomInboundSession::from_room_key_payload(room_key);

    let before_decrypt_snapshot = inbound.to_canonical_frame_bytes()?;
    let msg0 = room_outbound.encrypt_next(b"message that must not reappear after rollback")?;

    assert_eq!(
        inbound.decrypt(&msg0)?.as_slice(),
        b"message that must not reappear after rollback"
    );

    // ATTACKER/STORAGE: restore the inbound room session to the exact state it
    // had before msg0 was decrypted. Without an external anti-rollback marker,
    // a pure local snapshot can revive the old message key.
    let mut rolled_back_inbound =
        RoomInboundSession::from_canonical_frame_bytes(&before_decrypt_snapshot)?;

    assert!(rolled_back_inbound.decrypt(&msg0).is_err());

    Ok(())
}

#[test]
#[ignore = "security target: requires production anti-rollback storage/monotonic marker"]
fn trust_store_rollback_must_not_revive_revoked_device_security_target() -> Result<()> {
    let world = AliceBobWorld::setup()?;
    let owner = TestOwner::new("p0-storage-rollback-trust-target");
    let expected_bob = ExpectedDeviceIdentity::new(BOB_USER_ID, BOB_DEVICE_ID);
    let trust_path = std::path::PathBuf::from("test_key_material")
        .join(owner.as_str())
        .join("trusted_identities.tsv");
    let snapshot_path = trust_path.with_extension("tsv.snapshot");

    let mut trust_store = TrustStore::load(owner.as_str())?;
    trust_store.verify_or_pin_expected_bundle(expected_bob, &world.bob_bundle)?;
    trust_store.mark_expected_device_verified(expected_bob)?;

    fs::copy(&trust_path, &snapshot_path)?;

    trust_store.revoke_expected_device(expected_bob)?;
    assert_eq!(
        trust_store.verification_state_for(expected_bob)?,
        VerificationState::Revoked,
    );

    // ATTACKER/STORAGE: restore the verified trust-store snapshot from before
    // revocation. Production storage must detect that rollback rather than
    // letting a revoked device regain room-key eligibility.
    fs::copy(&snapshot_path, &trust_path)?;

    let rolled_back_store = TrustStore::load(owner.as_str())?;
    assert_ne!(
        rolled_back_store.verification_state_for(expected_bob)?,
        VerificationState::Verified,
    );

    Ok(())
}
