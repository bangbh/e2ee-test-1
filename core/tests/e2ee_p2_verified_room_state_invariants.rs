#![cfg(any(feature = "post-quantum", feature = "mlkem-pqcrypto"))]

use anyhow::Result;
use safe_e2ee_core::device_bundle::ExpectedDeviceIdentity;
use safe_e2ee_core::mldsa_identity::MLDSAIdentityKeyPair;
use safe_e2ee_core::verified_room_state::*;

const ROOM_ID: &str = "!p2-verified-room-state:example.org";
const ALICE: &str = "@alice:example.org";
const BOB: &str = "@bob:example.org";
const MALLORY: &str = "@mallory:example.org";
const ALICE_DEVICE: &str = "ALICE_PHONE";
const BOB_DEVICE: &str = "BOB_PHONE";
const MALLORY_DEVICE: &str = "MALLORY_PHONE";

struct TestKeys {
    alice: MLDSAIdentityKeyPair,
    bob: MLDSAIdentityKeyPair,
    mallory: MLDSAIdentityKeyPair,
}

fn test_keys() -> TestKeys {
    TestKeys {
        alice: MLDSAIdentityKeyPair::new(),
        bob: MLDSAIdentityKeyPair::new(),
        mallory: MLDSAIdentityKeyPair::new(),
    }
}

fn signers(keys: &TestKeys) -> TrustedRoomSigners {
    let mut signers = TrustedRoomSigners::new();
    signers.add_verified_device(
        ExpectedDeviceIdentity::new(ALICE, ALICE_DEVICE),
        keys.alice.public_key_bytes(),
    );
    signers.add_verified_device(
        ExpectedDeviceIdentity::new(BOB, BOB_DEVICE),
        keys.bob.public_key_bytes(),
    );
    signers.add_verified_device(
        ExpectedDeviceIdentity::new(MALLORY, MALLORY_DEVICE),
        keys.mallory.public_key_bytes(),
    );
    signers
}

fn create_state(keys: &TestKeys, signers: &TrustedRoomSigners) -> Result<VerifiedRoomState> {
    let create = sign_room_state_event(
        unsigned_room_create_event(ROOM_ID, "$create", ALICE, ALICE_DEVICE),
        &keys.alice,
    )?;
    VerifiedRoomState::from_create_event(signers, &create)
}

fn invite_bob(
    keys: &TestKeys,
    state: &VerifiedRoomState,
    event_id: &str,
) -> Result<SignedRoomStateEvent> {
    sign_room_state_event(
        unsigned_invite_event(
            ROOM_ID,
            event_id,
            state.last_event_id(),
            ALICE,
            ALICE_DEVICE,
            BOB,
            BOB_DEVICE,
            state.room_epoch(),
            state.member_epoch() + 1,
        ),
        &keys.alice,
    )
}

fn join_bob(
    keys: &TestKeys,
    state: &VerifiedRoomState,
    event_id: &str,
) -> Result<SignedRoomStateEvent> {
    sign_room_state_event(
        unsigned_join_event(
            ROOM_ID,
            event_id,
            state.last_event_id(),
            BOB,
            BOB_DEVICE,
            state.room_epoch(),
            state.member_epoch() + 1,
        ),
        &keys.bob,
    )
}

#[test]
fn tampering_signed_room_state_target_is_rejected() -> Result<()> {
    let keys = test_keys();
    let signers = signers(&keys);
    let mut state = create_state(&keys, &signers)?;

    let mut invite = invite_bob(&keys, &state, "$invite-bob")?;
    invite.unsigned.target_user_id = Some(MALLORY.to_owned());
    invite.unsigned.target_device_id = Some(MALLORY_DEVICE.to_owned());

    assert!(
        state.apply_event(&signers, &invite).is_err(),
        "mutating a signed room-state event must break signature verification"
    );
    assert!(!state.is_active_device(MALLORY, MALLORY_DEVICE));

    Ok(())
}

#[test]
fn linear_chain_rejects_wrong_prev_epoch_skip_and_replay() -> Result<()> {
    let keys = test_keys();
    let signers = signers(&keys);
    let mut state = create_state(&keys, &signers)?;

    let wrong_prev = sign_room_state_event(
        unsigned_invite_event(
            ROOM_ID,
            "$wrong-prev",
            "$not-the-current-head",
            ALICE,
            ALICE_DEVICE,
            BOB,
            BOB_DEVICE,
            state.room_epoch(),
            state.member_epoch() + 1,
        ),
        &keys.alice,
    )?;
    assert!(state.apply_event(&signers, &wrong_prev).is_err());

    let skipped_epoch = sign_room_state_event(
        unsigned_invite_event(
            ROOM_ID,
            "$skipped-member-epoch",
            state.last_event_id(),
            ALICE,
            ALICE_DEVICE,
            BOB,
            BOB_DEVICE,
            state.room_epoch(),
            state.member_epoch() + 2,
        ),
        &keys.alice,
    )?;
    assert!(state.apply_event(&signers, &skipped_epoch).is_err());

    let valid_invite = invite_bob(&keys, &state, "$valid-invite")?;
    state.apply_event(&signers, &valid_invite)?;

    assert!(
        state.apply_event(&signers, &valid_invite).is_err(),
        "the same event_id must not be accepted twice"
    );

    Ok(())
}

#[test]
fn joined_non_admin_cannot_invite_another_device() -> Result<()> {
    let keys = test_keys();
    let signers = signers(&keys);
    let mut state = create_state(&keys, &signers)?;

    let invite = invite_bob(&keys, &state, "$invite-bob")?;
    state.apply_event(&signers, &invite)?;

    let join = join_bob(&keys, &state, "$join-bob")?;
    state.apply_event(&signers, &join)?;

    assert!(state.is_active_device(BOB, BOB_DEVICE));

    let bob_invites_mallory = sign_room_state_event(
        unsigned_invite_event(
            ROOM_ID,
            "$bob-invites-mallory",
            state.last_event_id(),
            BOB,
            BOB_DEVICE,
            MALLORY,
            MALLORY_DEVICE,
            state.room_epoch(),
            state.member_epoch() + 1,
        ),
        &keys.bob,
    )?;

    assert!(
        state.apply_event(&signers, &bob_invites_mallory).is_err(),
        "minimal policy only allows active admin/creator devices to invite"
    );
    assert!(!state.is_active_device(MALLORY, MALLORY_DEVICE));

    Ok(())
}

#[test]
fn leave_removes_device_and_changes_state_hash() -> Result<()> {
    let keys = test_keys();
    let signers = signers(&keys);
    let mut state = create_state(&keys, &signers)?;

    let invite = invite_bob(&keys, &state, "$invite-bob")?;
    state.apply_event(&signers, &invite)?;
    let join = join_bob(&keys, &state, "$join-bob")?;
    state.apply_event(&signers, &join)?;

    let before_leave_hash = state.state_hash();
    assert!(state.is_active_device(BOB, BOB_DEVICE));

    let leave = sign_room_state_event(
        unsigned_leave_event(
            ROOM_ID,
            "$leave-bob",
            state.last_event_id(),
            BOB,
            BOB_DEVICE,
            state.room_epoch(),
            state.member_epoch() + 1,
        ),
        &keys.bob,
    )?;
    state.apply_event(&signers, &leave)?;

    assert!(!state.is_active_device(BOB, BOB_DEVICE));
    assert_ne!(before_leave_hash, state.state_hash());

    Ok(())
}
