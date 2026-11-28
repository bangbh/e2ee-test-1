#![no_main]

use anyhow::Result;
use libfuzzer_sys::fuzz_target;
use safe_e2ee_core::room_key_distribution::{
    open_room_key_from_device, EncryptedRoomKeyForDevice, OneToOneRoomKeyTransport,
};
use safe_e2ee_core::room_session::{RoomInboundSession, RoomKeyPayload, RoomMessageEnvelope};

const ROOM_ID: &str = "!fuzz-room:example.org";
const SESSION_ID: &str = "fuzz-session";
const ALICE: &str = "@alice:example.org";
const BOB: &str = "@bob:example.org";
const ALICE_DEVICE: &str = "ALICE_PHONE";
const BOB_DEVICE: &str = "BOB_PHONE";

#[derive(Default)]
struct EchoPqTransport;

impl OneToOneRoomKeyTransport for EchoPqTransport {
    fn is_pq_protected(&self) -> bool {
        true
    }

    fn seal_to_device(
        &mut self,
        _recipient_user_id: &str,
        _recipient_device_id: &str,
        plaintext: &[u8],
    ) -> Result<Vec<u8>> {
        Ok(plaintext.to_vec())
    }

    fn open_from_device(
        &mut self,
        _sender_user_id: &str,
        _sender_device_id: &str,
        ciphertext: &[u8],
    ) -> Result<Vec<u8>> {
        Ok(ciphertext.to_vec())
    }
}

fn encrypted_from_ciphertext(ciphertext: &[u8]) -> EncryptedRoomKeyForDevice {
    EncryptedRoomKeyForDevice {
        recipient_user_id: BOB.to_owned(),
        recipient_device_id: BOB_DEVICE.to_owned(),
        sender_user_id: ALICE.to_owned(),
        sender_device_id: ALICE_DEVICE.to_owned(),
        room_id: ROOM_ID.to_owned(),
        session_id: SESSION_ID.to_owned(),
        ciphertext: ciphertext.to_vec(),
    }
}

fuzz_target!(|data: &[u8]| {
    // Raw canonical parsers must fail closed for malformed room-key/session
    // inputs and wrong frame-type confusion.
    let parsed_payload = RoomKeyPayload::from_canonical_frame_bytes(data);
    let _ = RoomInboundSession::from_canonical_frame_bytes(data);
    let _ = RoomMessageEnvelope::from_canonical_frame_bytes(data);

    // Production room-key receive path: transport is PQ-marked, but the
    // decrypted bytes are arbitrary fuzzer input. This must not install a room
    // session unless the payload is canonical and all metadata binds correctly.
    let mut transport = EchoPqTransport;
    let encrypted = encrypted_from_ciphertext(data);
    let _ = open_room_key_from_device(&mut transport, &encrypted, BOB, BOB_DEVICE);

    // If the bytes happen to be a valid canonical RoomKeyPayload, exercise both
    // the roundtrip encoder and the positive metadata-bound open path.
    if let Ok(payload) = parsed_payload {
        let encoded = match payload.to_canonical_frame_bytes() {
            Ok(encoded) => encoded,
            Err(_) => return,
        };
        let mut transport = EchoPqTransport;
        let encrypted = EncryptedRoomKeyForDevice {
            recipient_user_id: BOB.to_owned(),
            recipient_device_id: BOB_DEVICE.to_owned(),
            sender_user_id: payload.sender_user_id.clone(),
            sender_device_id: payload.sender_device_id.clone(),
            room_id: payload.room_id.clone(),
            session_id: payload.session_id.clone(),
            ciphertext: encoded,
        };
        let _ = open_room_key_from_device(&mut transport, &encrypted, BOB, BOB_DEVICE);
    }
});
