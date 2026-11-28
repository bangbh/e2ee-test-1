#![no_main]

use libfuzzer_sys::fuzz_target;
use safe_e2ee_core::device_bundle::ExpectedDeviceIdentity;
use safe_e2ee_core::mldsa_identity::MLDSAIdentityKeyPair;
use safe_e2ee_core::verified_room_state::*;

const ROOM_ID: &str = "!fuzz-room:example.org";
const ALICE: &str = "@alice:example.org";
const BOB: &str = "@bob:example.org";
const MALLORY: &str = "@mallory:example.org";
const ALICE_DEVICE: &str = "ALICE_PHONE";
const BOB_DEVICE: &str = "BOB_PHONE";
const MALLORY_DEVICE: &str = "MALLORY_PHONE";

fuzz_target!(|data: &[u8]| {
    let alice_key = MLDSAIdentityKeyPair::new();
    let bob_key = MLDSAIdentityKeyPair::new();
    let mallory_key = MLDSAIdentityKeyPair::new();

    let mut signers = TrustedRoomSigners::new();
    signers.add_verified_device(
        ExpectedDeviceIdentity::new(ALICE, ALICE_DEVICE),
        alice_key.public_key_bytes(),
    );
    signers.add_verified_device(
        ExpectedDeviceIdentity::new(BOB, BOB_DEVICE),
        bob_key.public_key_bytes(),
    );
    signers.add_verified_device(
        ExpectedDeviceIdentity::new(MALLORY, MALLORY_DEVICE),
        mallory_key.public_key_bytes(),
    );

    let create = match sign_room_state_event(
        unsigned_room_create_event(ROOM_ID, "$create", ALICE, ALICE_DEVICE),
        &alice_key,
    ) {
        Ok(event) => event,
        Err(_) => return,
    };

    let mut state = match VerifiedRoomState::from_create_event(&signers, &create) {
        Ok(state) => state,
        Err(_) => return,
    };

    for (idx, byte) in data.iter().copied().take(32).enumerate() {
        let event_id = format!("$fuzz-{}-{}", idx, byte);
        let use_good_prev = byte & 0b0000_0001 == 0;
        let prev = if use_good_prev {
            state.last_event_id().to_owned()
        } else {
            format!("$bad-prev-{}", idx)
        };
        let room_epoch = if byte & 0b0000_0010 == 0 {
            state.room_epoch()
        } else {
            state.room_epoch().saturating_add(1)
        };
        let member_epoch = if byte & 0b0000_0100 == 0 {
            state.member_epoch().saturating_add(1)
        } else {
            state.member_epoch().saturating_add(2)
        };

        let signed = match byte % 5 {
            0 => sign_room_state_event(
                unsigned_invite_event(
                    ROOM_ID,
                    event_id,
                    prev,
                    ALICE,
                    ALICE_DEVICE,
                    BOB,
                    BOB_DEVICE,
                    room_epoch,
                    member_epoch,
                ),
                &alice_key,
            ),
            1 => sign_room_state_event(
                unsigned_join_event(ROOM_ID, event_id, prev, BOB, BOB_DEVICE, room_epoch, member_epoch),
                &bob_key,
            ),
            2 => sign_room_state_event(
                unsigned_invite_event(
                    ROOM_ID,
                    event_id,
                    prev,
                    BOB,
                    BOB_DEVICE,
                    MALLORY,
                    MALLORY_DEVICE,
                    room_epoch,
                    member_epoch,
                ),
                &bob_key,
            ),
            3 => sign_room_state_event(
                unsigned_leave_event(ROOM_ID, event_id, prev, BOB, BOB_DEVICE, room_epoch, member_epoch),
                &bob_key,
            ),
            _ => sign_room_state_event(
                unsigned_kick_event(
                    ROOM_ID,
                    event_id,
                    prev,
                    ALICE,
                    ALICE_DEVICE,
                    BOB,
                    BOB_DEVICE,
                    room_epoch,
                    member_epoch,
                ),
                &alice_key,
            ),
        };

        if let Ok(event) = signed {
            let before_epoch = state.member_epoch();
            let _ = state.apply_event(&signers, &event);
            assert!(state.member_epoch() >= before_epoch);
            assert_eq!(state.room_id(), ROOM_ID);
            assert_eq!(state.room_epoch(), 1);
            assert_eq!(state.state_hash(), state.state_hash());
        }
    }
});
